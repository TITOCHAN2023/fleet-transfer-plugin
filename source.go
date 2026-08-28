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
	current, err := os.Lstat(path)
	if err != nil || current.Mode()&os.ModeSymlink != 0 || !os.SameFile(after, current) {
		return nil, problem("unsafe_source", "source changed while it was being opened")
	}

	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return nil, problem("io_error", "hash source: %v", err)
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
			SHA256:    hex.EncodeToString(hash.Sum(nil)),
			ChunkSize: chunkSize,
		},
	}, nil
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

	if err := writer.header(message{V: protocolVersion, Type: "ready", Manifest: &source.manifest}); err != nil {
		return err
	}
	for {
		var ctl control
		if err := reader.header(&ctl); err != nil {
			return err
		}
		if ctl.V != protocolVersion {
			return problem("unsupported_version", "protocol version %d is not supported", ctl.V)
		}
		switch ctl.Type {
		case "read":
			payload, digest, err := source.chunk(ctl.Offset, ctl.Length)
			if err != nil {
				return err
			}
			if err := writer.header(message{V: protocolVersion, Type: "chunk", Offset: offset(ctl.Offset), Length: len(payload), SHA256: digest}); err != nil {
				return err
			}
			if err := writer.bytes(payload); err != nil {
				return err
			}
		case "prefix":
			digest, err := source.prefix(ctl.Offset)
			if err != nil {
				return err
			}
			if err := writer.header(message{V: protocolVersion, Type: "prefix", Offset: offset(ctl.Offset), SHA256: digest}); err != nil {
				return err
			}
		case "close":
			if err := sourceUnchanged(source.file, source.info); err != nil {
				return err
			}
			return writer.header(message{V: protocolVersion, Type: "done"})
		case "cancel":
			if err := source.close(); err != nil {
				return problem("io_error", "close canceled source: %v", err)
			}
			return writer.header(message{V: protocolVersion, Type: "canceled"})
		default:
			return problem("protocol_error", "source does not accept %q", ctl.Type)
		}
	}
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
