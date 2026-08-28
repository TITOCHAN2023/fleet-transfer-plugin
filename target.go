package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"
)

type resumeState struct {
	V              int    `json:"v"`
	Destination    string `json:"destination"`
	Size           int64  `json:"size"`
	SHA256         string `json:"sha256"`
	ChunkSize      int    `json:"chunk_size"`
	TransferID     string `json:"transfer_id"`
	Source         string `json:"source"`
	VerifiedOffset int64  `json:"verified_offset"`
	PrefixSHA256   string `json:"prefix_sha256"`
}

type targetFile struct {
	destination string
	partial     string
	sidecar     string
	file        *os.File
	manifest    fileManifest
	state       resumeState
	prefix      hash.Hash
}

func openTarget(input targetInput) (*targetFile, error) {
	directory, err := absoluteDirectory(input.Directory)
	if err != nil {
		return nil, err
	}
	if err := validateFileName(input.Name); err != nil {
		return nil, err
	}
	if err := validateBinding("transfer_id", input.TransferID, 128); err != nil {
		return nil, err
	}
	if err := validateBinding("source", input.Source, 256); err != nil {
		return nil, err
	}
	destination := filepath.Join(directory, input.Name)
	manifest, err := validateManifest(input.Manifest)
	if err != nil {
		return nil, err
	}
	if err := destinationAvailable(destination); err != nil {
		return nil, err
	}
	dirInfo, err := os.Stat(directory)
	if err != nil || !dirInfo.IsDir() {
		return nil, problem("invalid_path", "destination directory is not available")
	}

	partial, sidecar := transferPaths(destination)
	target := &targetFile{
		destination: destination,
		partial:     partial,
		sidecar:     sidecar,
		manifest:    manifest,
		state: resumeState{
			TransferID: input.TransferID,
			Source:     input.Source,
		},
	}
	partExists, err := pathExists(partial)
	if err != nil {
		return nil, err
	}
	stateExists, err := pathExists(sidecar)
	if err != nil {
		return nil, err
	}
	if partExists != stateExists {
		return nil, problem("partial_conflict", "partial file and resume state must both exist")
	}
	if !partExists {
		if err := target.create(); err != nil {
			return nil, err
		}
		return target, nil
	}
	if err := target.resume(); err != nil {
		return nil, err
	}
	return target, nil
}

func validateManifest(manifest fileManifest) (fileManifest, error) {
	if manifest.Name == "" || manifest.Name == "." || manifest.Name == ".." || filepath.Base(manifest.Name) != manifest.Name {
		return fileManifest{}, problem("invalid_request", "manifest name must be a base name")
	}
	if manifest.Size < 0 || manifest.Size > maxSafeInteger {
		return fileManifest{}, problem("invalid_request", "manifest size is invalid")
	}
	if !validHash(manifest.SHA256) {
		return fileManifest{}, problem("invalid_request", "manifest sha256 is invalid")
	}
	chunkSize, err := normalizedChunk(manifest.ChunkSize)
	if err != nil {
		return fileManifest{}, err
	}
	manifest.ChunkSize = chunkSize
	return manifest, nil
}

func destinationAvailable(path string) error {
	info, err := os.Lstat(path)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return problem("unsafe_target", "destination must not be a symbolic link")
		}
		return problem("target_exists", "destination already exists")
	}
	if !errors.Is(err, os.ErrNotExist) {
		return problem("invalid_path", "inspect destination: %v", err)
	}
	return nil
}

func transferPaths(destination string) (string, string) {
	digest := sha256.Sum256([]byte(destination))
	stem := ".fleet-transfer-" + hex.EncodeToString(digest[:8])
	dir := filepath.Dir(destination)
	return filepath.Join(dir, stem+".part"), filepath.Join(dir, stem+".json")
}

func pathExists(path string) (bool, error) {
	info, err := os.Lstat(path)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return false, problem("unsafe_target", "%s must not be a symbolic link", filepath.Base(path))
		}
		if !info.Mode().IsRegular() {
			return false, problem("unsafe_target", "%s must be a regular file", filepath.Base(path))
		}
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, problem("invalid_path", "inspect %s: %v", filepath.Base(path), err)
}

func (t *targetFile) create() error {
	file, err := os.OpenFile(t.partial, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return problem("partial_conflict", "create partial file: %v", err)
	}
	t.file = file
	t.state = resumeState{
		V:              protocolVersion,
		Destination:    t.destination,
		Size:           t.manifest.Size,
		SHA256:         t.manifest.SHA256,
		ChunkSize:      t.manifest.ChunkSize,
		TransferID:     t.state.TransferID,
		Source:         t.state.Source,
		VerifiedOffset: 0,
		PrefixSHA256:   emptyDigest(),
	}
	t.prefix = sha256.New()
	if err := t.persistState(); err != nil {
		_ = t.close()
		_ = os.Remove(t.partial)
		return err
	}
	return nil
}

func (t *targetFile) resume() error {
	state, err := readState(t.sidecar)
	if err != nil {
		return err
	}
	if state.V != protocolVersion || state.Destination != t.destination || state.Size != t.manifest.Size || state.SHA256 != t.manifest.SHA256 || state.ChunkSize != t.manifest.ChunkSize || state.TransferID != t.state.TransferID || state.Source != t.state.Source {
		return problem("partial_conflict", "resume state does not match this transfer")
	}
	if state.VerifiedOffset < 0 || state.VerifiedOffset > state.Size || (state.VerifiedOffset != state.Size && state.VerifiedOffset%int64(state.ChunkSize) != 0) || !validHash(state.PrefixSHA256) {
		return problem("partial_conflict", "resume state is invalid")
	}
	file, err := openRegular(t.partial, os.O_RDWR)
	if err != nil {
		return err
	}
	t.file = file
	t.state = state
	info, err := file.Stat()
	if err != nil {
		_ = t.close()
		return problem("io_error", "stat partial file: %v", err)
	}
	if info.Size() < state.VerifiedOffset {
		_ = t.close()
		return problem("partial_conflict", "partial file is shorter than its verified offset")
	}
	if err := t.verifyPrefix(); err != nil {
		_ = t.close()
		return err
	}
	if info.Size() > state.VerifiedOffset {
		if err := file.Truncate(state.VerifiedOffset); err != nil {
			_ = t.close()
			return problem("io_error", "truncate unverified tail: %v", err)
		}
		if err := file.Sync(); err != nil {
			_ = t.close()
			return problem("io_error", "sync truncated partial file: %v", err)
		}
	}
	return nil
}

func (t *targetFile) verifyPrefix() error {
	if _, err := t.file.Seek(0, io.SeekStart); err != nil {
		return problem("io_error", "rewind partial file: %v", err)
	}
	t.prefix = sha256.New()
	remaining := t.state.VerifiedOffset
	buffer := make([]byte, t.manifest.ChunkSize)
	for remaining > 0 {
		length := len(buffer)
		if remaining < int64(length) {
			length = int(remaining)
		}
		if _, err := io.ReadFull(t.file, buffer[:length]); err != nil {
			return problem("partial_conflict", "read verified partial data: %v", err)
		}
		if _, err := t.prefix.Write(buffer[:length]); err != nil {
			return problem("io_error", "hash verified partial data: %v", err)
		}
		remaining -= int64(length)
	}
	if prefixDigest(t.prefix) != t.state.PrefixSHA256 {
		return problem("partial_conflict", "verified partial data was modified")
	}
	return nil
}

func (t *targetFile) writeChunk(offset int64, payload []byte, declaredHash string) error {
	if offset != t.state.VerifiedOffset {
		return problem("protocol_error", "expected offset %d, got %d", t.state.VerifiedOffset, offset)
	}
	if len(payload) == 0 || len(payload) > t.manifest.ChunkSize || offset+int64(len(payload)) > t.manifest.Size {
		return problem("protocol_error", "invalid chunk length %d at offset %d", len(payload), offset)
	}
	expected := t.manifest.ChunkSize
	if remaining := t.manifest.Size - offset; remaining < int64(expected) {
		expected = int(remaining)
	}
	if len(payload) != expected {
		return problem("protocol_error", "chunk length at offset %d must be %d", offset, expected)
	}
	if !validHash(declaredHash) {
		return problem("protocol_error", "chunk sha256 is invalid")
	}
	digest := sha256.Sum256(payload)
	actual := hex.EncodeToString(digest[:])
	if actual != declaredHash {
		return problem("integrity_error", "chunk sha256 mismatch at offset %d", offset)
	}
	if _, err := t.file.Seek(offset, io.SeekStart); err != nil {
		return problem("io_error", "seek partial file: %v", err)
	}
	if _, err := t.file.Write(payload); err != nil {
		return problem("io_error", "write partial file: %v", err)
	}
	if err := t.file.Sync(); err != nil {
		return problem("io_error", "sync partial file: %v", err)
	}
	t.state.VerifiedOffset += int64(len(payload))
	if _, err := t.prefix.Write(payload); err != nil {
		return problem("io_error", "hash received prefix: %v", err)
	}
	t.state.PrefixSHA256 = prefixDigest(t.prefix)
	return t.persistState()
}

func (t *targetFile) commit() error {
	if t.state.VerifiedOffset != t.manifest.Size {
		return problem("protocol_error", "cannot commit %d of %d bytes", t.state.VerifiedOffset, t.manifest.Size)
	}
	if _, err := t.file.Seek(0, io.SeekStart); err != nil {
		return problem("io_error", "rewind partial file: %v", err)
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, t.file); err != nil {
		return problem("io_error", "hash partial file: %v", err)
	}
	if actual := hex.EncodeToString(hash.Sum(nil)); actual != t.manifest.SHA256 {
		return problem("integrity_error", "final sha256 mismatch")
	}
	if err := t.file.Sync(); err != nil {
		return problem("io_error", "sync completed file: %v", err)
	}
	if err := t.close(); err != nil {
		return problem("io_error", "close completed file: %v", err)
	}
	if err := destinationAvailable(t.destination); err != nil {
		return err
	}
	if err := os.Link(t.partial, t.destination); err != nil {
		if errors.Is(err, os.ErrExist) {
			return problem("target_exists", "destination appeared before commit")
		}
		return problem("io_error", "atomically publish destination: %v", err)
	}
	_ = syncDirectory(filepath.Dir(t.destination))
	// The destination is complete once the no-clobber link succeeds. Cleanup is
	// best effort so a harmless stale resume file cannot turn success into a
	// false failure after the final path is already visible.
	_ = os.Remove(t.partial)
	_ = os.Remove(t.sidecar)
	_ = syncDirectory(filepath.Dir(t.destination))
	return nil
}

func (t *targetFile) persistState() error {
	encoded, err := json.Marshal(t.state)
	if err != nil {
		return problem("io_error", "encode resume state: %v", err)
	}
	encoded = append(encoded, '\n')
	dir := filepath.Dir(t.sidecar)
	temp, err := os.CreateTemp(dir, ".fleet-transfer-state-*")
	if err != nil {
		return problem("io_error", "create resume state: %v", err)
	}
	tempPath := temp.Name()
	removeTemp := true
	defer func() {
		_ = temp.Close()
		if removeTemp {
			_ = os.Remove(tempPath)
		}
	}()
	if err := temp.Chmod(0o600); err != nil {
		return problem("io_error", "protect resume state: %v", err)
	}
	if _, err := temp.Write(encoded); err != nil {
		return problem("io_error", "write resume state: %v", err)
	}
	if err := temp.Sync(); err != nil {
		return problem("io_error", "sync resume state: %v", err)
	}
	if err := temp.Close(); err != nil {
		return problem("io_error", "close resume state: %v", err)
	}
	if err := replaceFile(tempPath, t.sidecar); err != nil {
		return problem("io_error", "publish resume state: %v", err)
	}
	removeTemp = false
	_ = syncDirectory(dir)
	return nil
}

func readState(path string) (resumeState, error) {
	file, err := openRegular(path, os.O_RDONLY)
	if err != nil {
		return resumeState{}, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return resumeState{}, problem("io_error", "stat resume state: %v", err)
	}
	if info.Size() > maxHeader {
		return resumeState{}, problem("partial_conflict", "resume state exceeds %d bytes", maxHeader)
	}
	var state resumeState
	decoder := json.NewDecoder(io.LimitReader(file, maxHeader))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&state); err != nil {
		return resumeState{}, problem("partial_conflict", "decode resume state: %v", err)
	}
	if err := requireJSONEnd(decoder); err != nil {
		return resumeState{}, problem("partial_conflict", "decode resume state: %v", err)
	}
	return state, nil
}

func openRegular(path string, flags int) (*os.File, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, problem("invalid_path", "inspect %s: %v", filepath.Base(path), err)
	}
	if before.Mode()&os.ModeSymlink != 0 || !before.Mode().IsRegular() {
		return nil, problem("unsafe_target", "%s must be a regular file, not a link", filepath.Base(path))
	}
	file, err := os.OpenFile(path, flags, 0)
	if err != nil {
		return nil, problem("invalid_path", "open %s: %v", filepath.Base(path), err)
	}
	after, err := file.Stat()
	if err != nil || !after.Mode().IsRegular() || !os.SameFile(before, after) {
		_ = file.Close()
		return nil, problem("unsafe_target", "%s changed while it was being opened", filepath.Base(path))
	}
	current, err := os.Lstat(path)
	if err != nil || current.Mode()&os.ModeSymlink != 0 || !os.SameFile(after, current) {
		_ = file.Close()
		return nil, problem("unsafe_target", "%s changed while it was being opened", filepath.Base(path))
	}
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		return nil, problem("io_error", "protect %s: %v", filepath.Base(path), err)
	}
	return file, nil
}

func (t *targetFile) close() error {
	if t.file == nil {
		return nil
	}
	err := t.file.Close()
	t.file = nil
	return err
}

func emptyDigest() string {
	digest := sha256.Sum256(nil)
	return hex.EncodeToString(digest[:])
}

func prefixDigest(prefix hash.Hash) string {
	return hex.EncodeToString(prefix.Sum(nil))
}

func absoluteDirectory(path string) (string, error) {
	if path == "" || !filepath.IsAbs(path) {
		return "", problem("invalid_path", "directory must be absolute")
	}
	return filepath.Clean(path), nil
}

func validateFileName(name string) error {
	if name == "" || name == "." || name == ".." || filepath.Base(name) != name {
		return problem("invalid_path", "name must be a single file name")
	}
	return nil
}

func validateBinding(field, value string, max int) error {
	if value == "" || strings.TrimSpace(value) != value || len(value) > max || !utf8.ValidString(value) {
		return problem("invalid_request", "%s is invalid", field)
	}
	for _, character := range value {
		if unicode.IsControl(character) {
			return problem("invalid_request", "%s must not contain control characters", field)
		}
	}
	return nil
}

func replaceFile(source, target string) error {
	if err := os.Rename(source, target); err == nil {
		return nil
	}
	if err := os.Remove(target); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.Rename(source, target)
}

func syncDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func serveTarget(reader *frameReader, writer *frameWriter, input targetInput) error {
	target, err := openTarget(input)
	if err != nil {
		return err
	}
	defer target.close()
	if err := writer.header(message{V: protocolVersion, Type: "ready", ResumeOffset: offset(target.state.VerifiedOffset), PrefixSHA256: target.state.PrefixSHA256}); err != nil {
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
		case "chunk":
			if ctl.Length <= 0 || ctl.Length > target.manifest.ChunkSize {
				return problem("protocol_error", "invalid chunk length %d", ctl.Length)
			}
			payload := make([]byte, ctl.Length)
			if err := reader.bytes(payload); err != nil {
				return err
			}
			if err := target.writeChunk(ctl.Offset, payload, ctl.SHA256); err != nil {
				return err
			}
			if err := writer.header(message{V: protocolVersion, Type: "ack", Offset: offset(target.state.VerifiedOffset)}); err != nil {
				return err
			}
		case "commit":
			if err := target.commit(); err != nil {
				return err
			}
			return writer.header(message{V: protocolVersion, Type: "complete", Path: target.destination})
		case "close":
			return writer.header(message{V: protocolVersion, Type: "done", ResumeOffset: offset(target.state.VerifiedOffset), PrefixSHA256: target.state.PrefixSHA256})
		default:
			return problem("protocol_error", "target does not accept %q", ctl.Type)
		}
	}
}
