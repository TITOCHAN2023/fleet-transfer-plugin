package main

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
)

type sourceFile struct {
	file     *os.File
	info     os.FileInfo
	manifest fileManifest
}

func openSource(input sourceInput) (*sourceFile, error) {
	limits, err := loadTransferLimits()
	if err != nil {
		return nil, err
	}
	return openSourceWithLimits(input, limits)
}

func openSourceWithLimits(input sourceInput, limits transferLimits) (*sourceFile, error) {
	chunkSize, err := normalizedChunk(input.ChunkSize)
	if err != nil {
		return nil, err
	}
	path, err := absolutePath(input.Path)
	if err != nil {
		return nil, err
	}

	before, err := os.Lstat(path)
	if err != nil {
		return nil, problem("invalid_path", "inspect source: %v", err)
	}
	if before.Mode()&os.ModeSymlink != 0 {
		return nil, problem("unsafe_source", "source must not be a symbolic link")
	}
	if !before.Mode().IsRegular() {
		return nil, problem("unsafe_source", "source must be a regular file")
	}
	if before.Size() > maxSafeInteger {
		return nil, problem("invalid_path", "source is larger than the protocol limit")
	}
	if err := limits.checkSize(before.Size()); err != nil {
		return nil, err
	}

	file, err := os.Open(path)
	if err != nil {
		return nil, problem("invalid_path", "open source: %v", err)
	}
	ok := false
	defer func() {
		if !ok {
			_ = file.Close()
		}
	}()

	after, err := file.Stat()
	if err != nil {
		return nil, problem("invalid_path", "stat source descriptor: %v", err)
	}
	if !after.Mode().IsRegular() || !os.SameFile(before, after) {
		return nil, problem("unsafe_source", "source changed while it was being opened")
	}
	if err := limits.checkSize(after.Size()); err != nil {
		return nil, err
	}
	current, err := os.Lstat(path)
	if err != nil || current.Mode()&os.ModeSymlink != 0 || !os.SameFile(after, current) {
		return nil, problem("unsafe_source", "source changed while it was being opened")
	}

	digest, err := hashExactly(file, after.Size())
	if err != nil {
		return nil, err
	}
	if err := sourceUnchanged(file, after); err != nil {
		return nil, err
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return nil, problem("io_error", "rewind source: %v", err)
	}

	ok = true
	return &sourceFile{
		file: file,
		info: after,
		manifest: fileManifest{
			Name:      filepath.Base(path),
			Size:      after.Size(),
			SHA256:    digest,
			ChunkSize: chunkSize,
		},
	}, nil
}

func hashExactly(reader io.Reader, size int64) (string, error) {
	hash := sha256.New()
	if _, err := io.CopyN(hash, reader, size); err != nil {
		return "", problem("io_error", "hash source: %v", err)
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func (s *sourceFile) close() error {
	if s.file == nil {
		return nil
	}
	err := s.file.Close()
	s.file = nil
	return err
}

func (s *sourceFile) chunk(offset int64, length int) ([]byte, string, error) {
	if err := sourceUnchanged(s.file, s.info); err != nil {
		return nil, "", err
	}
	if offset < 0 || offset%int64(s.manifest.ChunkSize) != 0 || offset >= s.manifest.Size {
		return nil, "", problem("protocol_error", "invalid source offset %d", offset)
	}
	expected := s.manifest.ChunkSize
	if remaining := s.manifest.Size - offset; remaining < int64(expected) {
		expected = int(remaining)
	}
	if length != expected {
		return nil, "", problem("protocol_error", "chunk length at offset %d must be %d", offset, expected)
	}
	if _, err := s.file.Seek(offset, io.SeekStart); err != nil {
		return nil, "", problem("io_error", "seek source: %v", err)
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(s.file, payload); err != nil {
		return nil, "", problem("io_error", "read source: %v", err)
	}
	if err := sourceUnchanged(s.file, s.info); err != nil {
		return nil, "", err
	}
	digest := sha256.Sum256(payload)
	return payload, hex.EncodeToString(digest[:]), nil
}

func (s *sourceFile) prefix(offset int64) (string, error) {
	if err := sourceUnchanged(s.file, s.info); err != nil {
		return "", err
	}
	if offset < 0 || offset > s.manifest.Size || (offset != s.manifest.Size && offset%int64(s.manifest.ChunkSize) != 0) {
		return "", problem("protocol_error", "invalid prefix offset %d", offset)
	}
	if _, err := s.file.Seek(0, io.SeekStart); err != nil {
		return "", problem("io_error", "rewind source for prefix: %v", err)
	}
	hash := sha256.New()
	if offset > 0 {
		if _, err := io.CopyN(hash, s.file, offset); err != nil {
			return "", problem("io_error", "hash source prefix: %v", err)
		}
	}
	if err := sourceUnchanged(s.file, s.info); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func sourceUnchanged(file *os.File, expected os.FileInfo) error {
	current, err := file.Stat()
	if err != nil {
		return problem("io_error", "stat source descriptor: %v", err)
	}
	if !current.Mode().IsRegular() || !os.SameFile(expected, current) || current.Size() != expected.Size() || !current.ModTime().Equal(expected.ModTime()) {
		return problem("source_changed", "source changed during transfer")
	}
	return nil
}

func serveSource(reader *frameReader, writer *frameWriter, input sourceInput) error {
	source, err := openSource(input)
	if err != nil {
		return err
	}
	defer source.close()

	if err := writeStatus(writer, "ready", map[string]any{"role": "source"}); err != nil {
		return err
	}
	if err := writer.peer(peerMessage{V: protocolVersion, Type: "manifest", Manifest: &source.manifest}); err != nil {
		return err
	}

	resume, local, err := readPeer(reader)
	if err != nil {
		return err
	}
	if canceled(local) {
		_ = writer.peer(peerMessage{V: protocolVersion, Type: "cancel"})
		return writeStatus(writer, "canceled", nil)
	}
	if local != nil {
		return problem("protocol_error", "source does not accept CONTROL type %q", local.Type)
	}
	if resume.Type == "error" {
		return peerProblem(resume)
	}
	if resume.Type == "cancel" {
		return writeStatus(writer, "canceled", nil)
	}
	if resume.Type != "resume" || resume.ResumeOffset == nil || !validHash(resume.PrefixSHA256) {
		return problem("protocol_error", "source expected a valid resume message")
	}
	prefix, err := source.prefix(*resume.ResumeOffset)
	if err != nil {
		sendPeerError(writer, err)
		return err
	}
	if prefix != resume.PrefixSHA256 {
		err := problem("integrity_error", "target resume prefix does not match source")
		sendPeerError(writer, err)
		return err
	}

	for next := *resume.ResumeOffset; next < source.manifest.Size; {
		length := source.manifest.ChunkSize
		if remaining := source.manifest.Size - next; remaining < int64(length) {
			length = int(remaining)
		}
		payload, digest, err := source.chunk(next, length)
		if err != nil {
			sendPeerError(writer, err)
			return err
		}
		if err := writer.peer(peerMessage{V: protocolVersion, Type: "chunk", Offset: offset(next), Length: len(payload), SHA256: digest}); err != nil {
			return err
		}
		if err := writer.data(payload); err != nil {
			return err
		}
		ack, local, err := readPeer(reader)
		if err != nil {
			return err
		}
		if canceled(local) {
			_ = writer.peer(peerMessage{V: protocolVersion, Type: "cancel"})
			return writeStatus(writer, "canceled", nil)
		}
		if local != nil {
			return problem("protocol_error", "source does not accept CONTROL type %q", local.Type)
		}
		if ack.Type == "error" {
			return peerProblem(ack)
		}
		if ack.Type == "cancel" {
			return writeStatus(writer, "canceled", nil)
		}
		want := next + int64(len(payload))
		if ack.Type != "ack" || ack.Offset == nil || *ack.Offset != want {
			return problem("protocol_error", "source expected ack offset %d", want)
		}
		next = want
	}

	if err := sourceUnchanged(source.file, source.info); err != nil {
		sendPeerError(writer, err)
		return err
	}
	if err := writer.peer(peerMessage{V: protocolVersion, Type: "commit", SHA256: source.manifest.SHA256}); err != nil {
		return err
	}
	complete, local, err := readPeer(reader)
	if err != nil {
		return err
	}
	if canceled(local) {
		_ = writer.peer(peerMessage{V: protocolVersion, Type: "cancel"})
		return writeStatus(writer, "canceled", nil)
	}
	if local != nil {
		return problem("protocol_error", "source does not accept CONTROL type %q", local.Type)
	}
	if complete.Type == "error" {
		return peerProblem(complete)
	}
	if complete.Type == "cancel" {
		return writeStatus(writer, "canceled", nil)
	}
	if complete.Type != "complete" {
		return problem("protocol_error", "source expected complete")
	}
	return writeStatus(writer, "complete", map[string]any{"sha256": source.manifest.SHA256, "size": source.manifest.Size})
}

func absolutePath(path string) (string, error) {
	if path == "" || !filepath.IsAbs(path) {
		return "", problem("invalid_path", "path must be absolute")
	}
	clean := filepath.Clean(path)
	if clean == string(filepath.Separator) {
		return "", problem("invalid_path", "path must name a file")
	}
	return clean, nil
}
