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
	Phase          string `json:"phase,omitempty"`
	Destination    string `json:"destination"`
	Size           int64  `json:"size"`
	SHA256         string `json:"sha256"`
	ChunkSize      int    `json:"chunk_size"`
	TransferID     string `json:"transfer_id"`
	SourceSHA256   string `json:"source_sha256"`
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
	published   bool
	limits      transferLimits
	nextSpace   int64
}

const (
	resumePhaseReceiving  = "receiving"
	resumePhasePublishing = "publishing"
	resumePhasePublished  = "published"
)

var (
	linkTargetFile                = os.Link
	linkOrphanReceipt             = os.Link
	afterTargetFileLink           = func(string) {}
	createOrphanReceiptQuarantine = func(directory string) (string, error) {
		return os.MkdirTemp(directory, ".fleet-transfer-receipt-*")
	}
	afterOrphanReceiptQuarantine = func(string) {}
	syncOrphanReceiptDirectory   = syncDirectory
)

func openTarget(input targetInput) (*targetFile, error) {
	limits, err := loadTransferLimits()
	if err != nil {
		return nil, err
	}
	return openTargetWithLimits(input, limits)
}

func openTargetWithLimits(input targetInput, limits transferLimits) (*targetFile, error) {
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
	if !validHash(input.SourceSHA256) {
		return nil, problem("invalid_request", "source must be an opaque lowercase SHA-256 binding")
	}
	destination := filepath.Join(directory, input.Name)
	manifest, err := validateManifest(input.Manifest)
	if err != nil {
		return nil, err
	}
	if err := limits.checkSize(manifest.Size); err != nil {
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
		limits:      limits,
		state: resumeState{
			TransferID:   input.TransferID,
			SourceSHA256: input.SourceSHA256,
		},
	}
	destinationInfo, destinationExists, err := inspectDestination(destination)
	if err != nil {
		return nil, err
	}
	if destinationExists {
		if err := target.openPublished(destinationInfo); err != nil {
			return nil, err
		}
		return target, nil
	}
	partExists, err := pathExists(partial)
	if err != nil {
		return nil, err
	}
	stateExists, err := pathExists(sidecar)
	if err != nil {
		return nil, err
	}
	if !partExists && stateExists {
		reaped, err := target.reapOrphanPublishedReceipt()
		if err != nil {
			return nil, err
		}
		if reaped {
			stateExists = false
		}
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

// reapOrphanPublishedReceipt releases a destination name after the user has
// removed or moved a successfully published file. It deliberately accepts no
// identity from the new request: the receipt proves only that the missing
// destination used to be ours, not that the next transfer is related to it.
//
// The receipt is first opened and decoded, then moved by verified inode into a
// private quarantine. Destination and partial paths are checked again after
// that move. A concurrent replacement is never removed or overwritten.
func (t *targetFile) reapOrphanPublishedReceipt() (bool, error) {
	stateFile, err := openRegularUnmodified(t.sidecar, os.O_RDONLY)
	if err != nil {
		return false, err
	}
	stateInfo, err := stateFile.Stat()
	if err != nil {
		_ = stateFile.Close()
		return false, problem("io_error", "stat published resume state: %v", err)
	}
	if stateInfo.Size() > maxHeader {
		_ = stateFile.Close()
		return false, problem("partial_conflict", "resume state exceeds %d bytes", maxHeader)
	}
	state, decodeErr := decodeState(stateFile)
	closeErr := stateFile.Close()
	if decodeErr != nil {
		return false, decodeErr
	}
	if closeErr != nil {
		return false, problem("io_error", "close published resume state: %v", closeErr)
	}
	if !validOrphanPublishedReceipt(state, t.destination) {
		return false, problem("partial_conflict", "orphan resume state is not a valid published receipt")
	}

	directory := filepath.Dir(t.destination)
	quarantine, err := createOrphanReceiptQuarantine(directory)
	if err != nil {
		return false, problem("io_error", "create receipt cleanup quarantine: %v", err)
	}
	if err := os.Chmod(quarantine, 0o700); err != nil {
		_ = os.Remove(quarantine)
		return false, problem("io_error", "protect receipt cleanup quarantine: %v", err)
	}
	defer os.Remove(quarantine)

	quarantined := filepath.Join(quarantine, "receipt")
	if err := moveVerified(t.sidecar, quarantined, stateInfo); err != nil {
		return false, err
	}
	receiptQuarantined := true
	defer func() {
		if receiptQuarantined {
			_ = removeVerifiedRegular(quarantined, stateInfo)
		}
	}()
	afterOrphanReceiptQuarantine(quarantined)

	_, destinationExists, destinationErr := inspectDestination(t.destination)
	partialExists, partialErr := pathExists(t.partial)
	if destinationErr != nil || destinationExists || partialErr != nil || partialExists {
		if err := restoreOrphanReceipt(quarantined, t.sidecar, stateInfo); err != nil {
			return false, err
		}
		receiptQuarantined = false
		switch {
		case destinationErr != nil:
			return false, destinationErr
		case destinationExists:
			return false, problem("target_exists", "destination appeared while cleaning published receipt")
		case partialErr != nil:
			return false, partialErr
		default:
			return false, problem("partial_conflict", "partial file appeared while cleaning published receipt")
		}
	}

	// Another owner may have installed a new sidecar without a partial. Do not
	// restore over it and do not let create() replace it.
	if stateExists, err := pathExists(t.sidecar); err != nil {
		return false, err
	} else if stateExists {
		return false, problem("partial_conflict", "resume state appeared while cleaning published receipt")
	}
	if err := removeVerifiedRegular(quarantined, stateInfo); err != nil {
		return false, err
	}
	receiptQuarantined = false
	// Receipt cleanup is only garbage collection. Unlike publication, it does
	// not need to fail on filesystems (notably Windows) that reject directory
	// fsync: a crash may resurrect the receipt, and the next open safely reaps it
	// again. No user data or idempotency proof is weakened.
	_ = syncOrphanReceiptDirectory(directory)
	return true, nil
}

func validOrphanPublishedReceipt(state resumeState, destination string) bool {
	chunkSize, err := normalizedChunk(state.ChunkSize)
	return err == nil &&
		state.V == resumeStateVersion &&
		state.Phase == resumePhasePublished &&
		state.Destination == destination &&
		state.Size >= 0 && state.Size <= maxSafeInteger &&
		validHash(state.SHA256) &&
		state.ChunkSize == chunkSize &&
		validateBinding("transfer_id", state.TransferID, 128) == nil &&
		validHash(state.SourceSHA256) &&
		state.VerifiedOffset == state.Size &&
		state.PrefixSHA256 == state.SHA256
}

func restoreOrphanReceipt(source, target string, expected os.FileInfo) error {
	current, err := os.Lstat(source)
	if err != nil || current.Mode()&os.ModeSymlink != 0 || !current.Mode().IsRegular() || !os.SameFile(expected, current) {
		return problem("unsafe_target", "quarantined resume state was replaced before restore")
	}
	// A hard link is the portable no-replace primitive available on every
	// filesystem this plugin supports (publication itself requires it). Unlike
	// Rename, it cannot overwrite a sidecar installed between check and restore.
	if err := linkOrphanReceipt(source, target); err != nil {
		if errors.Is(err, os.ErrExist) {
			return problem("unsafe_target", "resume state was replaced while cleaning published receipt")
		}
		return problem("io_error", "restore published receipt: %v", err)
	}
	restored, err := os.Lstat(target)
	if err != nil || restored.Mode()&os.ModeSymlink != 0 || !restored.Mode().IsRegular() || !os.SameFile(expected, restored) {
		cause := problem("unsafe_target", "restored resume state was replaced")
		if err == nil && linkStillMatchesSource(source, restored) {
			return cleanupLinkedFailure(target, restored, cause)
		}
		return cause
	}
	if err := removeVerifiedRegular(source, expected); err != nil {
		return err
	}
	return nil
}

func inspectDestination(path string) (os.FileInfo, bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, problem("invalid_path", "inspect destination: %v", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, true, problem("unsafe_target", "destination must not be a symbolic link")
	}
	if !info.Mode().IsRegular() {
		return nil, true, problem("target_exists", "destination already exists")
	}
	return info, true, nil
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
	_, exists, err := inspectDestination(path)
	if err != nil {
		return err
	}
	if exists {
		return problem("target_exists", "destination already exists")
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
	if err := t.limits.checkCapacity(filepath.Dir(t.destination), t.manifest.Size); err != nil {
		return err
	}
	file, err := os.OpenFile(t.partial, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return problem("partial_conflict", "create partial file: %v", err)
	}
	t.file = file
	t.state = resumeState{
		V:              resumeStateVersion,
		Phase:          resumePhaseReceiving,
		Destination:    t.destination,
		Size:           t.manifest.Size,
		SHA256:         t.manifest.SHA256,
		ChunkSize:      t.manifest.ChunkSize,
		TransferID:     t.state.TransferID,
		SourceSHA256:   t.state.SourceSHA256,
		VerifiedOffset: 0,
		PrefixSHA256:   emptyDigest(),
	}
	t.prefix = sha256.New()
	t.nextSpace = nextSpaceCheck(0)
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
	phase, ok := normalizedResumePhase(state)
	if !ok || !t.stateBindingMatches(state) || (phase != resumePhaseReceiving && phase != resumePhasePublishing) {
		return problem("partial_conflict", "resume state does not match this transfer")
	}
	if state.VerifiedOffset < 0 || state.VerifiedOffset > state.Size || (state.VerifiedOffset != state.Size && state.VerifiedOffset%int64(state.ChunkSize) != 0) || !validHash(state.PrefixSHA256) {
		return problem("partial_conflict", "resume state is invalid")
	}
	if phase == resumePhasePublishing && (state.VerifiedOffset != state.Size || state.PrefixSHA256 != state.SHA256) {
		return problem("partial_conflict", "publishing state is not a complete verified transfer")
	}
	state.V = resumeStateVersion
	state.Phase = phase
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
	if err := t.limits.checkCapacity(filepath.Dir(t.destination), t.manifest.Size-t.state.VerifiedOffset); err != nil {
		_ = t.close()
		return err
	}
	t.nextSpace = nextSpaceCheck(t.state.VerifiedOffset)
	return nil
}

func normalizedResumePhase(state resumeState) (string, bool) {
	switch {
	case state.V == 1 && state.Phase == "":
		return resumePhaseReceiving, true
	case state.V == resumeStateVersion && (state.Phase == resumePhaseReceiving || state.Phase == resumePhasePublishing || state.Phase == resumePhasePublished):
		return state.Phase, true
	default:
		return "", false
	}
}

func (t *targetFile) stateBindingMatches(state resumeState) bool {
	return state.Destination == t.destination &&
		state.Size == t.manifest.Size &&
		state.SHA256 == t.manifest.SHA256 &&
		state.ChunkSize == t.manifest.ChunkSize &&
		state.TransferID == t.state.TransferID &&
		state.SourceSHA256 == t.state.SourceSHA256
}

func (t *targetFile) openPublished(destinationInfo os.FileInfo) error {
	stateExists, err := pathExists(t.sidecar)
	if err != nil {
		return err
	}
	if !stateExists {
		return problem("target_exists", "destination already exists")
	}
	state, err := readState(t.sidecar)
	if err != nil {
		return err
	}
	phase, ok := normalizedResumePhase(state)
	if !ok || !t.stateBindingMatches(state) || (phase != resumePhasePublishing && phase != resumePhasePublished) {
		return problem("target_exists", "destination already exists")
	}
	if state.VerifiedOffset != state.Size || state.PrefixSHA256 != state.SHA256 || !validHash(state.PrefixSHA256) {
		return problem("partial_conflict", "published resume state is invalid")
	}

	destination, err := openRegularUnmodified(t.destination, os.O_RDONLY)
	if err != nil {
		return err
	}
	keepDestinationOpen := false
	defer func() {
		if !keepDestinationOpen {
			_ = destination.Close()
		}
	}()
	hashedInfo, err := verifyCompleteFile(destination, t.destination, t.manifest)
	if err != nil {
		return err
	}
	if !os.SameFile(destinationInfo, hashedInfo) {
		return problem("unsafe_target", "destination changed while verifying published transfer")
	}

	partExists, err := pathExists(t.partial)
	if err != nil {
		return err
	}
	if phase == resumePhasePublishing && !partExists {
		return problem("partial_conflict", "publishing receipt is missing its partial file")
	}
	if partExists {
		partialInfo, err := os.Lstat(t.partial)
		if err != nil || !os.SameFile(hashedInfo, partialInfo) {
			return problem("unsafe_target", "published partial path does not match destination")
		}
	}

	t.state = state
	t.state.V = resumeStateVersion
	t.state.Phase = resumePhasePublished
	if phase != resumePhasePublished {
		if err := t.persistState(); err != nil {
			return err
		}
	}
	t.published = true
	if partExists {
		_ = removeVerifiedRegular(t.partial, hashedInfo)
	}
	_ = syncDirectory(filepath.Dir(t.destination))
	t.file = destination
	keepDestinationOpen = true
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
	if t.published || t.state.Phase != resumePhaseReceiving {
		return problem("protocol_error", "cannot write chunks after publication started")
	}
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
	end := offset + int64(len(payload))
	if t.nextSpace == 0 || end >= t.nextSpace {
		if err := t.limits.checkCapacity(filepath.Dir(t.destination), t.manifest.Size-offset); err != nil {
			return err
		}
		t.nextSpace = nextSpaceCheck(end)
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
	if t.published {
		if t.file == nil {
			return problem("io_error", "published target file is not open")
		}
		_, err := verifyCompleteFile(t.file, t.destination, t.manifest)
		return err
	}
	if t.state.VerifiedOffset != t.manifest.Size {
		return problem("protocol_error", "cannot commit %d of %d bytes", t.state.VerifiedOffset, t.manifest.Size)
	}
	if t.file == nil {
		return problem("io_error", "target file is not open")
	}
	hashedInfo, err := verifyCompleteFile(t.file, t.partial, t.manifest)
	if err != nil {
		return err
	}
	if err := t.file.Sync(); err != nil {
		return problem("io_error", "sync completed file: %v", err)
	}
	t.state.V = resumeStateVersion
	t.state.Phase = resumePhasePublishing
	if err := t.persistState(); err != nil {
		return err
	}
	if err := destinationAvailable(t.destination); err != nil {
		return err
	}
	if err := verifyOpenPath(t.file, t.partial, hashedInfo); err != nil {
		return err
	}
	if err := linkTargetFile(t.partial, t.destination); err != nil {
		if errors.Is(err, os.ErrExist) {
			return problem("target_exists", "destination appeared before commit")
		}
		return problem("io_error", "atomically publish destination: %v", err)
	}
	createdInfo, err := os.Lstat(t.destination)
	if err != nil {
		return problem("unsafe_target", "inspect newly linked destination: %v", err)
	}
	// A source-path swap can make os.Link create a link to the wrong inode. That
	// link is safe to remove only while it still matches the current source path;
	// a destination replacement observed after os.Link is never cleanup-owned.
	if createdInfo.Mode()&os.ModeSymlink != 0 || !createdInfo.Mode().IsRegular() || !os.SameFile(hashedInfo, createdInfo) {
		cause := problem("unsafe_target", "new destination does not name the hashed file")
		if linkStillMatchesSource(t.partial, createdInfo) {
			return cleanupLinkedFailure(t.destination, createdInfo, cause)
		}
		return cause
	}
	afterTargetFileLink(t.destination)
	if err := verifyLinkedFile(t.file, t.partial, t.destination, hashedInfo, createdInfo); err != nil {
		return cleanupLinkedFailure(t.destination, createdInfo, err)
	}
	if err := t.close(); err != nil {
		return cleanupLinkedFailure(t.destination, createdInfo, problem("io_error", "close completed file: %v", err))
	}
	t.state.Phase = resumePhasePublished
	if err := t.persistState(); err != nil {
		return cleanupLinkedFailure(t.destination, createdInfo, err)
	}
	_ = syncDirectory(filepath.Dir(t.destination))
	// The published receipt is durable before the private hard-link name is
	// removed. A new protocol round can therefore prove ownership without ever
	// treating an arbitrary pre-existing destination as this transfer.
	t.published = true
	_ = removeVerifiedRegular(t.partial, hashedInfo)
	_ = syncDirectory(filepath.Dir(t.destination))
	return nil
}

func linkStillMatchesSource(source string, linked os.FileInfo) bool {
	current, err := os.Lstat(source)
	if err == nil && os.SameFile(current, linked) {
		return true
	}
	// os.Link follows a symbolic-link source on some supported platforms and
	// hard-links the symlink inode on others. Both outcomes must be recognized
	// so the just-created destination link can be removed without touching the
	// symlink or its target.
	current, err = os.Stat(source)
	return err == nil && os.SameFile(current, linked)
}

func verifyCompleteFile(file *os.File, path string, manifest fileManifest) (os.FileInfo, error) {
	before, err := file.Stat()
	if err != nil {
		return nil, problem("io_error", "stat completed file: %v", err)
	}
	if !before.Mode().IsRegular() || before.Size() != manifest.Size {
		return nil, problem("integrity_error", "completed file size changed")
	}
	if err := verifyOpenPath(file, path, before); err != nil {
		return nil, err
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return nil, problem("io_error", "rewind completed file: %v", err)
	}
	digest := sha256.New()
	if _, err := io.Copy(digest, file); err != nil {
		return nil, problem("io_error", "hash completed file: %v", err)
	}
	if actual := hex.EncodeToString(digest.Sum(nil)); actual != manifest.SHA256 {
		return nil, problem("integrity_error", "final sha256 mismatch")
	}
	after, err := file.Stat()
	if err != nil {
		return nil, problem("io_error", "restat completed file: %v", err)
	}
	if !after.Mode().IsRegular() || after.Size() != before.Size() || !os.SameFile(before, after) {
		return nil, problem("unsafe_target", "completed file changed while it was hashed")
	}
	if err := verifyOpenPath(file, path, after); err != nil {
		return nil, err
	}
	return after, nil
}

func verifyOpenPath(file *os.File, path string, expected os.FileInfo) error {
	currentFile, err := file.Stat()
	if err != nil {
		return problem("io_error", "stat open completed file: %v", err)
	}
	currentPath, err := os.Lstat(path)
	if err != nil {
		return problem("unsafe_target", "inspect completed path: %v", err)
	}
	if !currentFile.Mode().IsRegular() || currentPath.Mode()&os.ModeSymlink != 0 || !currentPath.Mode().IsRegular() ||
		!os.SameFile(expected, currentFile) || !os.SameFile(expected, currentPath) {
		return problem("unsafe_target", "completed path no longer names the hashed file")
	}
	return nil
}

func verifyLinkedFile(file *os.File, partial, destination string, hashedInfo, createdInfo os.FileInfo) error {
	if createdInfo.Mode()&os.ModeSymlink != 0 || !createdInfo.Mode().IsRegular() || !os.SameFile(hashedInfo, createdInfo) {
		return problem("unsafe_target", "new destination does not name the hashed file")
	}
	if err := verifyOpenPath(file, partial, hashedInfo); err != nil {
		return err
	}
	current, err := os.Lstat(destination)
	if err != nil || current.Mode()&os.ModeSymlink != 0 || !current.Mode().IsRegular() ||
		!os.SameFile(createdInfo, current) || !os.SameFile(hashedInfo, current) {
		return problem("unsafe_target", "destination changed after it was linked")
	}
	return nil
}

func cleanupLinkedFailure(destination string, createdInfo os.FileInfo, cause error) error {
	if err := removeVerifiedEntry(destination, createdInfo); err != nil {
		return problem("unsafe_target", "%v; refusing to delete a replaced destination: %v", cause, err)
	}
	return cause
}

func removeVerifiedRegular(path string, expected os.FileInfo) error {
	current, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if current.Mode()&os.ModeSymlink != 0 || !current.Mode().IsRegular() || !os.SameFile(expected, current) {
		return problem("unsafe_target", "%s no longer names the verified file", filepath.Base(path))
	}
	return removeVerifiedEntry(path, expected)
}

func removeVerifiedEntry(path string, expected os.FileInfo) error {
	directory := filepath.Dir(path)
	quarantine, err := os.MkdirTemp(directory, ".fleet-transfer-link-*")
	if err != nil {
		return problem("io_error", "create link cleanup quarantine: %v", err)
	}
	if err := os.Chmod(quarantine, 0o700); err != nil {
		_ = os.Remove(quarantine)
		return problem("io_error", "protect link cleanup quarantine: %v", err)
	}
	defer os.Remove(quarantine)

	current, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !os.SameFile(expected, current) {
		return problem("unsafe_target", "%s was replaced", filepath.Base(path))
	}
	movedPath := filepath.Join(quarantine, "link")
	if err := os.Rename(path, movedPath); err != nil {
		return problem("io_error", "quarantine new destination link: %v", err)
	}
	moved, err := os.Lstat(movedPath)
	if err != nil || !os.SameFile(expected, moved) {
		if _, currentErr := os.Lstat(path); errors.Is(currentErr, os.ErrNotExist) {
			_ = os.Rename(movedPath, path)
		}
		return problem("unsafe_target", "%s changed while being quarantined", filepath.Base(path))
	}
	if err := os.Remove(movedPath); err != nil {
		return problem("io_error", "delete new destination link: %v", err)
	}
	_ = syncDirectory(directory)
	return nil
}

func (t *targetFile) cancel() error {
	if t.published {
		return nil
	}
	if t.file == nil {
		return problem("io_error", "target file is not open")
	}
	partialInfo, err := t.file.Stat()
	if err != nil {
		return problem("io_error", "stat canceled partial file: %v", err)
	}
	if err := t.close(); err != nil {
		return problem("io_error", "close canceled partial file: %v", err)
	}

	stateFile, err := openRegular(t.sidecar, os.O_RDONLY)
	if err != nil {
		return err
	}
	stateInfo, err := stateFile.Stat()
	if err != nil {
		_ = stateFile.Close()
		return problem("io_error", "stat canceled resume state: %v", err)
	}
	if stateInfo.Size() > maxHeader {
		_ = stateFile.Close()
		return problem("partial_conflict", "resume state exceeds %d bytes", maxHeader)
	}
	state, decodeErr := decodeState(stateFile)
	closeErr := stateFile.Close()
	if decodeErr != nil {
		return decodeErr
	}
	if closeErr != nil {
		return problem("io_error", "close canceled resume state: %v", closeErr)
	}
	if state != t.state {
		return problem("partial_conflict", "resume state changed before cancel")
	}

	directory := filepath.Dir(t.destination)
	quarantine, err := os.MkdirTemp(directory, ".fleet-transfer-cancel-*")
	if err != nil {
		return problem("io_error", "create cancel quarantine: %v", err)
	}
	if err := os.Chmod(quarantine, 0o700); err != nil {
		_ = os.Remove(quarantine)
		return problem("io_error", "protect cancel quarantine: %v", err)
	}
	defer os.Remove(quarantine)

	partialQuarantine := filepath.Join(quarantine, "partial")
	stateQuarantine := filepath.Join(quarantine, "state")
	if err := moveVerified(t.partial, partialQuarantine, partialInfo); err != nil {
		return err
	}
	if err := moveVerified(t.sidecar, stateQuarantine, stateInfo); err != nil {
		_ = restoreVerified(partialQuarantine, t.partial, partialInfo)
		return err
	}
	if err := os.Remove(partialQuarantine); err != nil {
		return problem("io_error", "delete canceled partial file: %v", err)
	}
	if err := os.Remove(stateQuarantine); err != nil {
		return problem("io_error", "delete canceled resume state: %v", err)
	}
	_ = syncDirectory(directory)
	return nil
}

func moveVerified(source, target string, expected os.FileInfo) error {
	current, err := os.Lstat(source)
	if err != nil {
		return problem("unsafe_target", "inspect cancel path %s: %v", filepath.Base(source), err)
	}
	if current.Mode()&os.ModeSymlink != 0 || !current.Mode().IsRegular() || !os.SameFile(expected, current) {
		return problem("unsafe_target", "cancel path %s changed before deletion", filepath.Base(source))
	}
	if err := os.Rename(source, target); err != nil {
		return problem("io_error", "quarantine %s: %v", filepath.Base(source), err)
	}
	moved, err := os.Lstat(target)
	if err != nil || moved.Mode()&os.ModeSymlink != 0 || !moved.Mode().IsRegular() || !os.SameFile(expected, moved) {
		_ = restoreVerified(target, source, expected)
		return problem("unsafe_target", "cancel path %s changed while being quarantined", filepath.Base(source))
	}
	return nil
}

func restoreVerified(source, target string, expected os.FileInfo) error {
	current, err := os.Lstat(source)
	if err != nil || current.Mode()&os.ModeSymlink != 0 || !current.Mode().IsRegular() || !os.SameFile(expected, current) {
		return problem("unsafe_target", "refusing to restore an unverified cancel path")
	}
	if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
		if err == nil {
			return problem("unsafe_target", "refusing to replace a path while restoring cancel state")
		}
		return problem("unsafe_target", "inspect cancel restore path: %v", err)
	}
	return os.Rename(source, target)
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
	return decodeState(file)
}

func decodeState(file *os.File) (resumeState, error) {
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
	return openRegularPath(path, flags, true)
}

func openRegularUnmodified(path string, flags int) (*os.File, error) {
	return openRegularPath(path, flags, false)
}

func openRegularPath(path string, flags int, protect bool) (*os.File, error) {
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
	if protect {
		if err := file.Chmod(0o600); err != nil {
			_ = file.Close()
			return nil, problem("io_error", "protect %s: %v", filepath.Base(path), err)
		}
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

func serveTarget(reader *frameReader, writer *frameWriter, input targetOpenInput) error {
	if err := writeStatus(writer, "ready", map[string]any{"role": "target"}); err != nil {
		return err
	}
	manifestMessage, local, err := readPeer(reader)
	if err != nil {
		return err
	}
	if canceled(local) {
		_ = writer.peer(peerMessage{V: protocolVersion, Type: "cancel"})
		return writeStatus(writer, "canceled", nil)
	}
	if local != nil {
		return problem("protocol_error", "target does not accept CONTROL type %q", local.Type)
	}
	if manifestMessage.Type == "error" {
		return peerProblem(manifestMessage)
	}
	if manifestMessage.Type != "manifest" || manifestMessage.Manifest == nil {
		return problem("protocol_error", "target expected manifest")
	}
	name := input.Name
	if name == "" {
		name = manifestMessage.Manifest.Name
	}
	target, err := openTarget(targetInput{
		Directory:    input.Directory,
		Name:         name,
		Manifest:     *manifestMessage.Manifest,
		TransferID:   input.TransferID,
		SourceSHA256: input.SourceSHA256,
	})
	if err != nil {
		sendPeerError(writer, err)
		return err
	}
	defer target.close()
	if err := writer.peer(peerMessage{
		V:            protocolVersion,
		Type:         "resume",
		ResumeOffset: offset(target.state.VerifiedOffset),
		PrefixSHA256: target.state.PrefixSHA256,
	}); err != nil {
		return err
	}

	for {
		message, local, err := readPeer(reader)
		if err != nil {
			return err
		}
		if canceled(local) {
			if err := target.cancel(); err != nil {
				sendPeerError(writer, err)
				return err
			}
			_ = writer.peer(peerMessage{V: protocolVersion, Type: "cancel"})
			return writeStatus(writer, "canceled", nil)
		}
		if local != nil {
			return problem("protocol_error", "target does not accept CONTROL type %q", local.Type)
		}
		switch message.Type {
		case "chunk":
			if message.Offset == nil || message.Length <= 0 || message.Length > target.manifest.ChunkSize || !validHash(message.SHA256) {
				err := problem("protocol_error", "invalid chunk metadata")
				sendPeerError(writer, err)
				return err
			}
			payload, local, err := readPeerBytes(reader)
			if err != nil {
				return err
			}
			if canceled(local) {
				if err := target.cancel(); err != nil {
					return err
				}
				_ = writer.peer(peerMessage{V: protocolVersion, Type: "cancel"})
				return writeStatus(writer, "canceled", nil)
			}
			if local != nil {
				return problem("protocol_error", "target does not accept CONTROL type %q while reading a chunk", local.Type)
			}
			if len(payload) != message.Length {
				err := problem("protocol_error", "chunk DATA length %d does not match metadata %d", len(payload), message.Length)
				sendPeerError(writer, err)
				return err
			}
			if err := target.writeChunk(*message.Offset, payload, message.SHA256); err != nil {
				sendPeerError(writer, err)
				return err
			}
			if err := writer.peer(peerMessage{V: protocolVersion, Type: "ack", Offset: offset(target.state.VerifiedOffset)}); err != nil {
				return err
			}
		case "commit":
			if message.SHA256 != target.manifest.SHA256 {
				err := problem("integrity_error", "commit sha256 does not match manifest")
				sendPeerError(writer, err)
				return err
			}
			if err := target.commit(); err != nil {
				sendPeerError(writer, err)
				return err
			}
			if err := writer.peer(peerMessage{V: protocolVersion, Type: "complete"}); err != nil {
				return err
			}
			return writeStatus(writer, "complete", map[string]any{"path": target.destination, "sha256": target.manifest.SHA256, "size": target.manifest.Size})
		case "cancel":
			if err := target.cancel(); err != nil {
				return err
			}
			return writeStatus(writer, "canceled", nil)
		case "error":
			return peerProblem(message)
		default:
			return problem("protocol_error", "target does not accept peer message %q", message.Type)
		}
	}
}
