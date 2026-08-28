package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestMain(m *testing.M) {
	_ = os.Unsetenv(maxBytesEnv)
	_ = os.Setenv(minFreeBytesEnv, "0")
	os.Exit(m.Run())
}

func TestZeroByteTransfer(t *testing.T) {
	dir := t.TempDir()
	sourcePath := filepath.Join(dir, "empty.txt")
	if err := os.WriteFile(sourcePath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	source, err := openSource(sourceInput{Path: sourcePath, ChunkSize: transportChunk})
	if err != nil {
		t.Fatal(err)
	}
	defer source.close()
	if source.manifest.Size != 0 || source.manifest.SHA256 != emptyDigest() {
		t.Fatalf("unexpected empty manifest: %+v", source.manifest)
	}

	destination := filepath.Join(dir, "received.txt")
	target, err := openTarget(targetRequest(destination, source.manifest))
	if err != nil {
		t.Fatal(err)
	}
	defer target.close()
	if err := target.commit(); err != nil {
		t.Fatal(err)
	}
	assertFile(t, destination, nil)
}

func TestSourceRejectsConfiguredSizeLimitBeforeHashing(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "source.bin")
	if err := os.WriteFile(path, []byte("too large"), 0o600); err != nil {
		t.Fatal(err)
	}
	limits := testTransferLimits(1, ^uint64(0))
	_, err := openSourceWithLimits(sourceInput{Path: path, ChunkSize: transportChunk}, limits)
	assertErrorCode(t, err, "file_too_large")
}

func TestHashExactlyDoesNotReadAppendedBytes(t *testing.T) {
	checked := []byte("checked")
	reader := bytes.NewReader(append(append([]byte{}, checked...), []byte("appended")...))
	digest, err := hashExactly(reader, int64(len(checked)))
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(checked)
	if digest != hex.EncodeToString(want[:]) {
		t.Fatalf("digest = %s, want %x", digest, want)
	}
	if reader.Len() != len("appended") {
		t.Fatalf("reader has %d bytes left, want %d", reader.Len(), len("appended"))
	}
}

func TestTargetRejectsConfiguredSizeLimitWithoutPartial(t *testing.T) {
	dir := t.TempDir()
	destination := filepath.Join(dir, "destination.bin")
	manifest := manifestFor("source.bin", []byte("too large"), transportChunk)
	_, err := openTargetWithLimits(targetRequest(destination, manifest), testTransferLimits(1, ^uint64(0)))
	assertErrorCode(t, err, "file_too_large")
	partial, sidecar := transferPaths(destination)
	assertMissing(t, partial)
	assertMissing(t, sidecar)
}

func TestTargetRejectsInsufficientSpaceWithoutPartial(t *testing.T) {
	dir := t.TempDir()
	destination := filepath.Join(dir, "destination.bin")
	manifest := manifestFor("source.bin", []byte("data"), transportChunk)
	limits := testTransferLimits(defaultMaxBytes, uint64(manifest.Size)+uint64(defaultMinFree)-1)
	_, err := openTargetWithLimits(targetRequest(destination, manifest), limits)
	assertErrorCode(t, err, "insufficient_space")
	partial, sidecar := transferPaths(destination)
	assertMissing(t, partial)
	assertMissing(t, sidecar)
}

func TestTargetAcceptsExactCapacityThreshold(t *testing.T) {
	dir := t.TempDir()
	destination := filepath.Join(dir, "destination.bin")
	manifest := manifestFor("source.bin", []byte("data"), transportChunk)
	available := uint64(manifest.Size) + uint64(defaultMinFree)
	target, err := openTargetWithLimits(targetRequest(destination, manifest), testTransferLimits(defaultMaxBytes, available))
	if err != nil {
		t.Fatal(err)
	}
	defer target.close()
}

func TestTargetCapacityLookupFailsClosed(t *testing.T) {
	dir := t.TempDir()
	destination := filepath.Join(dir, "destination.bin")
	manifest := manifestFor("source.bin", []byte("data"), transportChunk)
	limits := transferLimits{
		maxBytes:     defaultMaxBytes,
		minFreeBytes: uint64(defaultMinFree),
		diskSpace:    func(string) (uint64, error) { return 0, errors.New("unavailable") },
	}
	_, err := openTargetWithLimits(targetRequest(destination, manifest), limits)
	assertErrorCode(t, err, "io_error")
	partial, sidecar := transferPaths(destination)
	assertMissing(t, partial)
	assertMissing(t, sidecar)
}

func TestResumeCapacityCountsOnlyRemainingBytes(t *testing.T) {
	dir := t.TempDir()
	destination := filepath.Join(dir, "destination.bin")
	data := patternedBytes(transportChunk * 2)
	manifest := manifestFor("source.bin", data, transportChunk)
	input := targetRequest(destination, manifest)
	first, err := openTargetWithLimits(input, testTransferLimits(defaultMaxBytes, ^uint64(0)))
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(data[:transportChunk])
	if err := first.writeChunk(0, data[:transportChunk], hex.EncodeToString(digest[:])); err != nil {
		t.Fatal(err)
	}
	if err := first.close(); err != nil {
		t.Fatal(err)
	}
	remaining := manifest.Size - int64(transportChunk)
	available := uint64(remaining) + uint64(defaultMinFree)
	resumed, err := openTargetWithLimits(input, testTransferLimits(defaultMaxBytes, available))
	if err != nil {
		t.Fatal(err)
	}
	defer resumed.close()
	if resumed.state.VerifiedOffset != int64(transportChunk) {
		t.Fatalf("resume offset = %d, want %d", resumed.state.VerifiedOffset, transportChunk)
	}
}

func TestResumeCapacityFailurePreservesCheckpoint(t *testing.T) {
	dir := t.TempDir()
	destination := filepath.Join(dir, "destination.bin")
	data := patternedBytes(transportChunk * 2)
	manifest := manifestFor("source.bin", data, transportChunk)
	input := targetRequest(destination, manifest)
	first, err := openTargetWithLimits(input, testTransferLimits(defaultMaxBytes, ^uint64(0)))
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(data[:transportChunk])
	if err := first.writeChunk(0, data[:transportChunk], hex.EncodeToString(digest[:])); err != nil {
		t.Fatal(err)
	}
	if err := first.close(); err != nil {
		t.Fatal(err)
	}
	partial, sidecar := transferPaths(destination)
	beforeState, err := readState(sidecar)
	if err != nil {
		t.Fatal(err)
	}
	beforePartial, err := os.ReadFile(partial)
	if err != nil {
		t.Fatal(err)
	}
	remaining := manifest.Size - beforeState.VerifiedOffset
	available := uint64(remaining) + uint64(defaultMinFree) - 1
	_, err = openTargetWithLimits(input, testTransferLimits(defaultMaxBytes, available))
	assertErrorCode(t, err, "insufficient_space")
	afterState, stateErr := readState(sidecar)
	if stateErr != nil {
		t.Fatal(stateErr)
	}
	if afterState != beforeState {
		t.Fatalf("resume state changed: before=%+v after=%+v", beforeState, afterState)
	}
	afterPartial, readErr := os.ReadFile(partial)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if !bytes.Equal(afterPartial, beforePartial) {
		t.Fatal("partial changed after capacity failure")
	}
}

func TestTargetRechecksSpaceBeforeWriting(t *testing.T) {
	dir := t.TempDir()
	destination := filepath.Join(dir, "destination.bin")
	data := patternedBytes(transportChunk * 2)
	manifest := manifestFor("source.bin", data, transportChunk)
	checks := 0
	limits := transferLimits{
		maxBytes:     defaultMaxBytes,
		minFreeBytes: uint64(defaultMinFree),
		diskSpace: func(string) (uint64, error) {
			checks++
			if checks == 1 {
				return ^uint64(0), nil
			}
			return uint64(manifest.Size) + uint64(defaultMinFree) - 1, nil
		},
	}
	target, err := openTargetWithLimits(targetRequest(destination, manifest), limits)
	if err != nil {
		t.Fatal(err)
	}
	defer target.close()
	target.nextSpace = transportChunk
	digest := sha256.Sum256(data[:transportChunk])
	err = target.writeChunk(0, data[:transportChunk], hex.EncodeToString(digest[:]))
	assertErrorCode(t, err, "insufficient_space")
	if target.state.VerifiedOffset != 0 {
		t.Fatalf("verified offset = %d, want 0", target.state.VerifiedOffset)
	}
	info, statErr := target.file.Stat()
	if statErr != nil {
		t.Fatal(statErr)
	}
	if info.Size() != 0 {
		t.Fatalf("partial size = %d, want 0", info.Size())
	}
	state, stateErr := readState(target.sidecar)
	if stateErr != nil {
		t.Fatal(stateErr)
	}
	if state.VerifiedOffset != 0 {
		t.Fatalf("persisted offset = %d, want 0", state.VerifiedOffset)
	}
}

func TestTransferLimitEnvironmentValidation(t *testing.T) {
	for _, value := range []string{"0", "-1", "not-a-number", "9007199254740992"} {
		t.Run(value, func(t *testing.T) {
			t.Setenv(maxBytesEnv, value)
			_, err := loadTransferLimits()
			assertErrorCode(t, err, "invalid_configuration")
		})
	}
}

func TestTransferLimitDefaults(t *testing.T) {
	t.Setenv(maxBytesEnv, "")
	t.Setenv(minFreeBytesEnv, "")
	limits, err := loadTransferLimits()
	if err != nil {
		t.Fatal(err)
	}
	if limits.maxBytes != defaultMaxBytes || limits.minFreeBytes != uint64(defaultMinFree) {
		t.Fatalf("limits = %+v", limits)
	}
}

func TestTransferLimitAllowsZeroReserve(t *testing.T) {
	t.Setenv(minFreeBytesEnv, "0")
	limits, err := loadTransferLimits()
	if err != nil {
		t.Fatal(err)
	}
	if limits.minFreeBytes != 0 {
		t.Fatalf("minimum free bytes = %d, want 0", limits.minFreeBytes)
	}
}

func TestDiskAvailableBytesSmoke(t *testing.T) {
	available, err := diskAvailableBytes(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if available == 0 {
		t.Fatal("available bytes must be positive")
	}
}

func testTransferLimits(maxBytes int64, available uint64) transferLimits {
	return transferLimits{
		maxBytes:     maxBytes,
		minFreeBytes: uint64(defaultMinFree),
		diskSpace:    func(string) (uint64, error) { return available, nil },
	}
}

func TestMultiChunkTransfer(t *testing.T) {
	data := patternedBytes(transportChunk*3 + 917)
	destination := transferDirect(t, data, transportChunk)
	assertFile(t, destination, data)
	if runtime.GOOS != "windows" {
		info, err := os.Stat(destination)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != 0o600 {
			t.Fatalf("destination mode = %o, want 600", got)
		}
	}
}

func TestResumeFromVerifiedChunk(t *testing.T) {
	dir := t.TempDir()
	data := patternedBytes(transportChunk*3 + 111)
	sourcePath := filepath.Join(dir, "source.bin")
	if err := os.WriteFile(sourcePath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	source, err := openSource(sourceInput{Path: sourcePath, ChunkSize: transportChunk})
	if err != nil {
		t.Fatal(err)
	}
	defer source.close()
	destination := filepath.Join(dir, "destination.bin")

	first, err := openTarget(targetRequest(destination, source.manifest))
	if err != nil {
		t.Fatal(err)
	}
	payload, digest, err := source.chunk(0, transportChunk)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.writeChunk(0, payload, digest); err != nil {
		t.Fatal(err)
	}
	if err := first.close(); err != nil {
		t.Fatal(err)
	}

	resumed, err := openTarget(targetRequest(destination, source.manifest))
	if err != nil {
		t.Fatal(err)
	}
	defer resumed.close()
	if resumed.state.VerifiedOffset != transportChunk {
		t.Fatalf("resume offset = %d, want %d", resumed.state.VerifiedOffset, transportChunk)
	}
	sourcePrefix, err := source.prefix(resumed.state.VerifiedOffset)
	if err != nil {
		t.Fatal(err)
	}
	if sourcePrefix != resumed.state.PrefixSHA256 {
		t.Fatalf("resume prefix = %s, source prefix = %s", resumed.state.PrefixSHA256, sourcePrefix)
	}
	writeRemaining(t, source, resumed)
	if err := resumed.commit(); err != nil {
		t.Fatal(err)
	}
	assertFile(t, destination, data)
}

func TestLegacyV1ResumeStateRemainsReadable(t *testing.T) {
	dir := t.TempDir()
	data := patternedBytes(transportChunk * 2)
	destination := filepath.Join(dir, "destination.bin")
	manifest := manifestFor("source.bin", data, transportChunk)
	input := targetRequest(destination, manifest)
	target, err := openTarget(input)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(data[:transportChunk])
	if err := target.writeChunk(0, data[:transportChunk], hex.EncodeToString(digest[:])); err != nil {
		t.Fatal(err)
	}
	if err := target.close(); err != nil {
		t.Fatal(err)
	}
	state, err := readState(target.sidecar)
	if err != nil {
		t.Fatal(err)
	}
	state.V = 1
	state.Phase = ""
	encoded, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target.sidecar, append(encoded, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}

	resumed, err := openTarget(input)
	if err != nil {
		t.Fatal(err)
	}
	defer resumed.close()
	if resumed.state.V != resumeStateVersion || resumed.state.Phase != resumePhaseReceiving || resumed.state.VerifiedOffset != transportChunk {
		t.Fatalf("normalized legacy state = %+v", resumed.state)
	}
}

func TestPublishingStateMustBeComplete(t *testing.T) {
	dir := t.TempDir()
	data := patternedBytes(transportChunk * 2)
	destination := filepath.Join(dir, "destination.bin")
	manifest := manifestFor("source.bin", data, transportChunk)
	input := targetRequest(destination, manifest)
	target, err := openTarget(input)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(data[:transportChunk])
	if err := target.writeChunk(0, data[:transportChunk], hex.EncodeToString(digest[:])); err != nil {
		t.Fatal(err)
	}
	target.state.Phase = resumePhasePublishing
	if err := target.persistState(); err != nil {
		t.Fatal(err)
	}
	if err := target.close(); err != nil {
		t.Fatal(err)
	}

	_, err = openTarget(input)
	assertErrorCode(t, err, "partial_conflict")
}

func TestTamperedPartialIsRejected(t *testing.T) {
	dir := t.TempDir()
	data := patternedBytes(transportChunk * 2)
	sourcePath := filepath.Join(dir, "source.bin")
	if err := os.WriteFile(sourcePath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	source, err := openSource(sourceInput{Path: sourcePath, ChunkSize: transportChunk})
	if err != nil {
		t.Fatal(err)
	}
	defer source.close()
	destination := filepath.Join(dir, "destination.bin")
	target, err := openTarget(targetRequest(destination, source.manifest))
	if err != nil {
		t.Fatal(err)
	}
	payload, digest, err := source.chunk(0, transportChunk)
	if err != nil {
		t.Fatal(err)
	}
	if err := target.writeChunk(0, payload, digest); err != nil {
		t.Fatal(err)
	}
	partial := target.partial
	if err := target.close(); err != nil {
		t.Fatal(err)
	}

	file, err := os.OpenFile(partial, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteAt([]byte{data[0] ^ 0xff}, 0); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}

	_, err = openTarget(targetRequest(destination, source.manifest))
	assertErrorCode(t, err, "partial_conflict")
}

func TestResumeBindingMustMatch(t *testing.T) {
	dir := t.TempDir()
	data := patternedBytes(transportChunk * 2)
	manifest := manifestFor("source.bin", data, transportChunk)
	destination := filepath.Join(dir, "destination.bin")
	firstInput := targetRequest(destination, manifest)
	first, err := openTarget(firstInput)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(data[:transportChunk])
	if err := first.writeChunk(0, data[:transportChunk], hex.EncodeToString(digest[:])); err != nil {
		t.Fatal(err)
	}
	if err := first.close(); err != nil {
		t.Fatal(err)
	}

	differentTransfer := firstInput
	differentTransfer.TransferID = "test-transfer-2"
	_, err = openTarget(differentTransfer)
	assertErrorCode(t, err, "partial_conflict")
	differentSource := firstInput
	differentSource.SourceSHA256 = hashText("different-source-binding")
	_, err = openTarget(differentSource)
	assertErrorCode(t, err, "partial_conflict")
}

func TestSourcePrefixUsesOriginalDescriptor(t *testing.T) {
	dir := t.TempDir()
	data := patternedBytes(transportChunk * 2)
	path := filepath.Join(dir, "source.bin")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	source, err := openSource(sourceInput{Path: path, ChunkSize: transportChunk})
	if err != nil {
		t.Fatal(err)
	}
	defer source.close()

	moved := filepath.Join(dir, "original.bin")
	if err := os.Rename(path, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, patternedBytes(transportChunk), 0o600); err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(data[:transportChunk])
	got, err := source.prefix(transportChunk)
	if err != nil {
		t.Fatal(err)
	}
	if got != hex.EncodeToString(want[:]) {
		t.Fatalf("prefix hash = %s, want %x", got, want)
	}
}

func TestSourceCancelClosesDescriptor(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "source.bin")
	if err := os.WriteFile(path, patternedBytes(transportChunk), 0o600); err != nil {
		t.Fatal(err)
	}
	var input bytes.Buffer
	writeTestControl(t, &input, openWithInput(t, "prepare_source", sourceInput{Path: path, ChunkSize: transportChunk}))
	writeTestControl(t, &input, localMessage{V: int(peerABIVersion), Type: "cancel"})
	var output bytes.Buffer
	if err := runSession(&input, &output); err != nil {
		t.Fatal(err)
	}
	frames := newFrameReader(&output)
	var ready, canceled localMessage
	if err := frames.control(&ready); err != nil || ready.Status != "ready" {
		t.Fatalf("source ready = %+v, err = %v", ready, err)
	}
	manifest, err := frames.next()
	if err != nil || manifest.kind != frameKindData {
		t.Fatalf("source manifest frame = %+v, err = %v", manifest, err)
	}
	cancelPeer, err := frames.next()
	if err != nil || cancelPeer.kind != frameKindData {
		t.Fatalf("source cancel peer frame = %+v, err = %v", cancelPeer, err)
	}
	if err := frames.control(&canceled); err != nil || canceled.Status != "canceled" {
		t.Fatalf("source cancel = %+v, err = %v", canceled, err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatalf("source descriptor remained open: %v", err)
	}
}

func TestTargetCancelRemovesMatchedResumeState(t *testing.T) {
	dir := t.TempDir()
	data := patternedBytes(transportChunk * 2)
	destination := filepath.Join(dir, "destination.bin")
	manifest := manifestFor("source.bin", data, transportChunk)
	input := targetRequest(destination, manifest)
	partial, sidecar := transferPaths(destination)

	var stream bytes.Buffer
	writeTestControl(t, &stream, openWithInput(t, "prepare_target", targetOpenFromInput(input)))
	writeTestPeer(t, &stream, peerMessage{V: protocolVersion, Type: "manifest", Manifest: &manifest})
	writeTestControl(t, &stream, localMessage{V: int(peerABIVersion), Type: "cancel"})
	var output bytes.Buffer
	if err := runSession(&stream, &output); err != nil {
		t.Fatal(err)
	}
	frames := newFrameReader(&output)
	var ready, canceled localMessage
	if err := frames.control(&ready); err != nil || ready.Status != "ready" {
		t.Fatalf("target ready = %+v, err = %v", ready, err)
	}
	resume, err := frames.next()
	if err != nil || resume.kind != frameKindData {
		t.Fatalf("target resume = %+v, err = %v", resume, err)
	}
	cancelPeer, err := frames.next()
	if err != nil || cancelPeer.kind != frameKindData {
		t.Fatalf("target cancel peer = %+v, err = %v", cancelPeer, err)
	}
	if err := frames.control(&canceled); err != nil || canceled.Status != "canceled" {
		t.Fatalf("target cancel = %+v, err = %v", canceled, err)
	}
	assertMissing(t, partial)
	assertMissing(t, sidecar)
	assertMissing(t, destination)
}

func TestTargetInterruptionKeepsResumeState(t *testing.T) {
	dir := t.TempDir()
	data := patternedBytes(transportChunk * 2)
	destination := filepath.Join(dir, "destination.bin")
	manifest := manifestFor("source.bin", data, transportChunk)
	input := targetRequest(destination, manifest)
	partial, sidecar := transferPaths(destination)

	var stream bytes.Buffer
	writeTestControl(t, &stream, openWithInput(t, "prepare_target", targetOpenFromInput(input)))
	writeTestPeer(t, &stream, peerMessage{V: protocolVersion, Type: "manifest", Manifest: &manifest})
	digest := sha256.Sum256(data[:transportChunk])
	writeTestPeer(t, &stream, peerMessage{V: protocolVersion, Type: "chunk", Offset: offset(0), Length: transportChunk, SHA256: hex.EncodeToString(digest[:])})
	writeTestData(t, &stream, data[:transportChunk])
	var output bytes.Buffer
	if err := runSession(&stream, &output); err == nil {
		t.Fatal("EOF interruption unexpectedly completed")
	}
	if _, err := os.Lstat(partial); err != nil {
		t.Fatalf("interruption removed partial file: %v", err)
	}
	if _, err := os.Lstat(sidecar); err != nil {
		t.Fatalf("interruption removed resume state: %v", err)
	}
	resumed, err := openTarget(input)
	if err != nil {
		t.Fatal(err)
	}
	defer resumed.close()
	if resumed.state.VerifiedOffset != transportChunk {
		t.Fatalf("resume offset = %d, want %d", resumed.state.VerifiedOffset, transportChunk)
	}
}

func TestTargetRejectsRawSourceIdentity(t *testing.T) {
	dir := t.TempDir()
	destination := filepath.Join(dir, "destination.bin")
	input := targetRequest(destination, manifestFor("source.bin", nil, transportChunk))
	input.SourceSHA256 = "raw-source-identity"
	_, err := openTarget(input)
	assertErrorCode(t, err, "invalid_request")
	partial, sidecar := transferPaths(destination)
	assertMissing(t, partial)
	assertMissing(t, sidecar)
}

func TestTargetCancelRefusesPartialPathSwap(t *testing.T) {
	dir := t.TempDir()
	destination := filepath.Join(dir, "destination.bin")
	manifest := manifestFor("source.bin", patternedBytes(transportChunk), transportChunk)
	target, err := openTarget(targetRequest(destination, manifest))
	if err != nil {
		t.Fatal(err)
	}
	original := target.partial + ".original"
	if err := os.Rename(target.partial, original); err != nil {
		t.Fatal(err)
	}
	foreign := []byte("do not delete")
	if err := os.WriteFile(target.partial, foreign, 0o600); err != nil {
		t.Fatal(err)
	}
	assertErrorCode(t, target.cancel(), "unsafe_target")
	assertFile(t, target.partial, foreign)
}

func TestTargetCancelRefusesSidecarSymlinkSwap(t *testing.T) {
	dir := t.TempDir()
	destination := filepath.Join(dir, "destination.bin")
	manifest := manifestFor("source.bin", patternedBytes(transportChunk), transportChunk)
	target, err := openTarget(targetRequest(destination, manifest))
	if err != nil {
		t.Fatal(err)
	}
	defer target.close()
	victim := filepath.Join(dir, "victim.txt")
	victimData := []byte("keep me")
	if err := os.WriteFile(victim, victimData, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(target.sidecar); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, target.sidecar); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	assertErrorCode(t, target.cancel(), "unsafe_target")
	assertFile(t, victim, victimData)
}

func TestExistingTargetIsNeverOverwritten(t *testing.T) {
	dir := t.TempDir()
	destination := filepath.Join(dir, "existing.txt")
	if err := os.WriteFile(destination, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := manifestFor("source.txt", []byte("replacement"), transportChunk)
	_, err := openTarget(targetRequest(destination, manifest))
	assertErrorCode(t, err, "target_exists")
	assertFile(t, destination, []byte("keep me"))
}

func TestMatchingExistingTargetWithoutReceiptIsNotIdempotent(t *testing.T) {
	dir := t.TempDir()
	destination := filepath.Join(dir, "existing.txt")
	data := []byte("already here with the exact expected content")
	if err := os.WriteFile(destination, data, 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := manifestFor("source.txt", data, transportChunk)
	_, err := openTarget(targetRequest(destination, manifest))
	assertErrorCode(t, err, "target_exists")
	assertFile(t, destination, data)
}

func TestPublishedTransferRetryConvergesAfterCompletionWriteFails(t *testing.T) {
	dir := t.TempDir()
	destination := filepath.Join(dir, "received.bin")
	data := patternedBytes(transportChunk + 19)
	manifest := manifestFor("source.bin", data, transportChunk)
	input := targetRequest(destination, manifest)
	firstStream := targetCommitStream(t, input, data)

	// ready, resume, and two acknowledgements are written before commit. The
	// fifth output is peer complete, so this fault is after durable publication
	// but before either peer_done or local completion can escape the process.
	failedOutput := &failFromWrite{failAt: 5}
	if err := runSession(bytes.NewReader(firstStream), failedOutput); err == nil {
		t.Fatal("completion write fault unexpectedly succeeded")
	}
	assertFile(t, destination, data)
	partial, sidecar := transferPaths(destination)
	assertMissing(t, partial)
	receipt, err := readState(sidecar)
	if err != nil {
		t.Fatal(err)
	}
	if receipt.V != resumeStateVersion || receipt.Phase != resumePhasePublished || receipt.TransferID != input.TransferID || receipt.SourceSHA256 != input.SourceSHA256 {
		t.Fatalf("published receipt = %+v", receipt)
	}

	retryStream := targetCommitStream(t, input, nil)
	var retryOutput bytes.Buffer
	if err := runSession(bytes.NewReader(retryStream), &retryOutput); err != nil {
		t.Fatalf("same transfer did not converge after publication: %v", err)
	}
	frames := newFrameReader(&retryOutput)
	var ready, completed localMessage
	if err := frames.control(&ready); err != nil || ready.Status != "ready" {
		t.Fatalf("retry ready = %+v, err = %v", ready, err)
	}
	resumeFrame, err := frames.next()
	if err != nil {
		t.Fatal(err)
	}
	var resume peerMessage
	if err := decodeStrict(resumeFrame.payload, &resume, "resume"); err != nil || resume.Type != "resume" || resume.ResumeOffset == nil || *resume.ResumeOffset != int64(len(data)) || resume.PrefixSHA256 != manifest.SHA256 {
		t.Fatalf("retry resume = %+v, err = %v", resume, err)
	}
	completeFrame, err := frames.next()
	if err != nil {
		t.Fatal(err)
	}
	var complete peerMessage
	if err := decodeStrict(completeFrame.payload, &complete, "complete"); err != nil || complete.Type != "complete" {
		t.Fatalf("retry peer complete = %+v, err = %v", complete, err)
	}
	if err := frames.control(&completed); err != nil || completed.Status != "complete" {
		t.Fatalf("retry completion = %+v, err = %v", completed, err)
	}

	differentTransfer := input
	differentTransfer.TransferID = "another-transfer"
	_, err = openTarget(differentTransfer)
	assertErrorCode(t, err, "target_exists")
	differentSource := input
	differentSource.SourceSHA256 = hashText("another-source")
	_, err = openTarget(differentSource)
	assertErrorCode(t, err, "target_exists")
	differentManifest := input
	differentManifest.Manifest = manifestFor("other.bin", []byte("other"), transportChunk)
	_, err = openTarget(differentManifest)
	assertErrorCode(t, err, "target_exists")
	assertFile(t, destination, data)
}

func TestPublishingReceiptRecoversLinkCreatedBeforeReceiptCommit(t *testing.T) {
	target, destination, data := targetReadyToCommit(t)
	target.state.Phase = resumePhasePublishing
	if err := target.persistState(); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(target.partial, destination); err != nil {
		t.Fatal(err)
	}
	if err := target.close(); err != nil {
		t.Fatal(err)
	}

	recovered, err := openTarget(targetRequest(destination, target.manifest))
	if err != nil {
		t.Fatal(err)
	}
	defer recovered.close()
	if !recovered.published || recovered.state.Phase != resumePhasePublished {
		t.Fatalf("recovered target = published:%v state:%+v", recovered.published, recovered.state)
	}
	if err := recovered.commit(); err != nil {
		t.Fatalf("recovered commit was not idempotent: %v", err)
	}
	assertFile(t, destination, data)
	assertMissing(t, target.partial)
}

func TestPublishedReceiptDoesNotBlessReplacedDestination(t *testing.T) {
	target, destination, _ := targetReadyToCommit(t)
	if err := target.commit(); err != nil {
		t.Fatal(err)
	}
	replacement := []byte("not the published transfer")
	if err := os.Remove(destination); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(destination, replacement, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := openTarget(targetRequest(destination, target.manifest))
	assertErrorCode(t, err, "integrity_error")
	assertFile(t, destination, replacement)
}

func TestOrphanPublishedReceiptAllowsDestinationReuse(t *testing.T) {
	target, destination, _ := targetReadyToCommit(t)
	if err := target.commit(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(destination); err != nil {
		t.Fatal(err)
	}

	newData := []byte("a new unrelated transfer may reuse the deleted destination")
	input := targetRequest(destination, manifestFor("new-source.bin", newData, transportChunk))
	input.TransferID = "new-transfer"
	input.SourceSHA256 = hashText("new-source")
	reused, err := openTarget(input)
	if err != nil {
		t.Fatalf("deleted published destination remained reserved: %v", err)
	}
	defer reused.close()
	if reused.state.Phase != resumePhaseReceiving || reused.state.TransferID != input.TransferID {
		t.Fatalf("reused target state = %+v", reused.state)
	}
	digest := sha256.Sum256(newData)
	if err := reused.writeChunk(0, newData, hex.EncodeToString(digest[:])); err != nil {
		t.Fatal(err)
	}
	if err := reused.commit(); err != nil {
		t.Fatal(err)
	}
	assertFile(t, destination, newData)
	assertNoGlob(t, filepath.Join(filepath.Dir(destination), ".fleet-transfer-receipt-*"))
}

func TestOrphanReceiptCleanupPreservesConcurrentDestination(t *testing.T) {
	target, destination, _ := targetReadyToCommit(t)
	if err := target.commit(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(destination); err != nil {
		t.Fatal(err)
	}
	replacement := []byte("destination installed during receipt cleanup")
	originalHook := afterOrphanReceiptQuarantine
	afterOrphanReceiptQuarantine = func(string) {
		if err := os.WriteFile(destination, replacement, 0o600); err != nil {
			t.Errorf("install replacement: %v", err)
		}
	}
	t.Cleanup(func() { afterOrphanReceiptQuarantine = originalHook })

	_, err := openTarget(targetRequest(destination, target.manifest))
	assertErrorCode(t, err, "target_exists")
	assertFile(t, destination, replacement)
	if _, err := readState(target.sidecar); err != nil {
		t.Fatalf("published receipt was not restored: %v", err)
	}
	assertNoGlob(t, filepath.Join(filepath.Dir(destination), ".fleet-transfer-receipt-*"))
}

func TestOrphanReceiptCleanupPreservesConcurrentPartial(t *testing.T) {
	target, destination, _ := targetReadyToCommit(t)
	if err := target.commit(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(destination); err != nil {
		t.Fatal(err)
	}
	foreign := []byte("partial installed during receipt cleanup")
	originalHook := afterOrphanReceiptQuarantine
	afterOrphanReceiptQuarantine = func(string) {
		if err := os.WriteFile(target.partial, foreign, 0o600); err != nil {
			t.Errorf("install partial: %v", err)
		}
	}
	t.Cleanup(func() { afterOrphanReceiptQuarantine = originalHook })

	_, err := openTarget(targetRequest(destination, target.manifest))
	assertErrorCode(t, err, "partial_conflict")
	assertFile(t, target.partial, foreign)
	if _, err := readState(target.sidecar); err != nil {
		t.Fatalf("published receipt was not restored: %v", err)
	}
	assertNoGlob(t, filepath.Join(filepath.Dir(destination), ".fleet-transfer-receipt-*"))
}

func TestOrphanReceiptCleanupDoesNotOverwriteConcurrentSidecar(t *testing.T) {
	target, destination, _ := targetReadyToCommit(t)
	if err := target.commit(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(destination); err != nil {
		t.Fatal(err)
	}
	replacement := []byte("unrelated sidecar must survive")
	originalHook := afterOrphanReceiptQuarantine
	afterOrphanReceiptQuarantine = func(string) {
		if err := os.WriteFile(target.sidecar, replacement, 0o600); err != nil {
			t.Errorf("install sidecar: %v", err)
		}
	}
	t.Cleanup(func() { afterOrphanReceiptQuarantine = originalHook })

	_, err := openTarget(targetRequest(destination, target.manifest))
	assertErrorCode(t, err, "partial_conflict")
	assertFile(t, target.sidecar, replacement)
	assertMissing(t, destination)
	assertMissing(t, target.partial)
	assertNoGlob(t, filepath.Join(filepath.Dir(destination), ".fleet-transfer-receipt-*"))
}

func TestOrphanReceiptRestorePreservesSidecarReplacedAfterLink(t *testing.T) {
	target, destination, _ := targetReadyToCommit(t)
	if err := target.commit(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(destination); err != nil {
		t.Fatal(err)
	}
	destinationReplacement := []byte("force receipt restore")
	originalHook := afterOrphanReceiptQuarantine
	afterOrphanReceiptQuarantine = func(string) {
		if err := os.WriteFile(destination, destinationReplacement, 0o600); err != nil {
			t.Errorf("install destination: %v", err)
		}
	}
	originalLink := linkOrphanReceipt
	linkedReceipt := target.sidecar + ".linked"
	sidecarReplacement := []byte("sidecar installed after no-replace link")
	linkOrphanReceipt = func(source, destination string) error {
		if err := os.Link(source, destination); err != nil {
			return err
		}
		if err := os.Rename(destination, linkedReceipt); err != nil {
			return err
		}
		return os.WriteFile(destination, sidecarReplacement, 0o600)
	}
	t.Cleanup(func() {
		afterOrphanReceiptQuarantine = originalHook
		linkOrphanReceipt = originalLink
	})

	_, err := openTarget(targetRequest(destination, target.manifest))
	assertErrorCode(t, err, "unsafe_target")
	assertFile(t, destination, destinationReplacement)
	assertFile(t, target.sidecar, sidecarReplacement)
	if _, err := readState(linkedReceipt); err != nil {
		t.Fatalf("linked original receipt was unexpectedly deleted: %v", err)
	}
}

func TestOrphanReceiptCleanupPreservesReceiptWhenQuarantineCreationFails(t *testing.T) {
	target, destination, _ := targetReadyToCommit(t)
	if err := target.commit(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(destination); err != nil {
		t.Fatal(err)
	}
	originalReceipt, err := os.ReadFile(target.sidecar)
	if err != nil {
		t.Fatal(err)
	}
	originalCreate := createOrphanReceiptQuarantine
	createOrphanReceiptQuarantine = func(string) (string, error) {
		return "", errors.New("injected quarantine failure")
	}
	t.Cleanup(func() { createOrphanReceiptQuarantine = originalCreate })

	_, err = openTarget(targetRequest(destination, target.manifest))
	assertErrorCode(t, err, "io_error")
	assertFile(t, target.sidecar, originalReceipt)
	assertMissing(t, destination)
	assertMissing(t, target.partial)
}

func TestOrphanReceiptCleanupTreatsDirectorySyncAsBestEffort(t *testing.T) {
	target, destination, _ := targetReadyToCommit(t)
	if err := target.commit(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(destination); err != nil {
		t.Fatal(err)
	}
	originalSync := syncOrphanReceiptDirectory
	syncOrphanReceiptDirectory = func(string) error {
		return errors.New("directory sync unsupported")
	}
	t.Cleanup(func() { syncOrphanReceiptDirectory = originalSync })

	reused, err := openTarget(targetRequest(destination, target.manifest))
	if err != nil {
		t.Fatalf("best-effort cleanup sync blocked reuse: %v", err)
	}
	defer reused.close()
	if reused.state.Phase != resumePhaseReceiving {
		t.Fatalf("reused target state = %+v", reused.state)
	}
}

func TestOrphanReceiptCleanupDoesNotDeleteQuarantineReplacement(t *testing.T) {
	target, destination, _ := targetReadyToCommit(t)
	if err := target.commit(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(destination); err != nil {
		t.Fatal(err)
	}
	replacement := []byte("quarantined receipt replacement must survive")
	var replacedPath string
	originalHook := afterOrphanReceiptQuarantine
	afterOrphanReceiptQuarantine = func(path string) {
		replacedPath = path
		if err := os.Remove(path); err != nil {
			t.Errorf("remove quarantined receipt: %v", err)
			return
		}
		if err := os.WriteFile(path, replacement, 0o600); err != nil {
			t.Errorf("replace quarantined receipt: %v", err)
		}
	}
	t.Cleanup(func() { afterOrphanReceiptQuarantine = originalHook })

	_, err := openTarget(targetRequest(destination, target.manifest))
	assertErrorCode(t, err, "unsafe_target")
	if replacedPath == "" {
		t.Fatal("receipt was not quarantined")
	}
	assertFile(t, replacedPath, replacement)
	assertMissing(t, destination)
	assertMissing(t, target.partial)
}

func TestOnlyValidPublishedReceiptCanBeReaped(t *testing.T) {
	target, destination, _ := targetReadyToCommit(t)
	if err := target.commit(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(destination); err != nil {
		t.Fatal(err)
	}
	state, err := readState(target.sidecar)
	if err != nil {
		t.Fatal(err)
	}
	state.Phase = resumePhasePublishing
	encoded, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target.sidecar, append(encoded, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}

	_, err = openTarget(targetRequest(destination, target.manifest))
	assertErrorCode(t, err, "partial_conflict")
	restored, err := readState(target.sidecar)
	if err != nil {
		t.Fatal(err)
	}
	if restored.Phase != resumePhasePublishing {
		t.Fatalf("non-published state was changed: %+v", restored)
	}
}

func TestPublishedRetryRejectsReplacementAfterOpen(t *testing.T) {
	target, destination, _ := targetReadyToCommit(t)
	if err := target.commit(); err != nil {
		t.Fatal(err)
	}
	reopened, err := openTarget(targetRequest(destination, target.manifest))
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.close()

	original := destination + ".published"
	if err := os.Rename(destination, original); err != nil {
		t.Fatal(err)
	}
	replacement := []byte("replacement after published retry opened")
	if err := os.WriteFile(destination, replacement, 0o600); err != nil {
		t.Fatal(err)
	}

	assertErrorCode(t, reopened.commit(), "unsafe_target")
	assertFile(t, destination, replacement)
}

func TestCommitRejectsPartialInodeSwapAtLink(t *testing.T) {
	target, destination, data := targetReadyToCommit(t)
	defer target.close()
	originalLink := linkTargetFile
	t.Cleanup(func() { linkTargetFile = originalLink })

	originalPath := target.partial + ".hashed"
	foreign := []byte("foreign partial must survive")
	linkTargetFile = func(source, destination string) error {
		if err := os.Rename(source, originalPath); err != nil {
			return err
		}
		if err := os.WriteFile(source, foreign, 0o600); err != nil {
			return err
		}
		return os.Link(source, destination)
	}

	assertErrorCode(t, target.commit(), "unsafe_target")
	assertMissing(t, destination)
	assertFile(t, target.partial, foreign)
	assertFile(t, originalPath, data)
	if _, err := os.Lstat(target.sidecar); err != nil {
		t.Fatalf("failed commit removed resume receipt: %v", err)
	}
	assertNoGlob(t, filepath.Join(filepath.Dir(destination), ".fleet-transfer-link-*"))
}

func TestCommitPreservesReplacementInstalledBeforeLinkReturns(t *testing.T) {
	target, destination, data := targetReadyToCommit(t)
	defer target.close()
	originalLink := linkTargetFile
	t.Cleanup(func() { linkTargetFile = originalLink })

	createdLink := destination + ".created-link"
	foreign := []byte("replacement installed before link returned")
	linkTargetFile = func(source, destination string) error {
		if err := os.Link(source, destination); err != nil {
			return err
		}
		if err := os.Rename(destination, createdLink); err != nil {
			return err
		}
		return os.WriteFile(destination, foreign, 0o600)
	}

	assertErrorCode(t, target.commit(), "unsafe_target")
	assertFile(t, destination, foreign)
	assertFile(t, createdLink, data)
	assertFile(t, target.partial, data)
	assertNoGlob(t, filepath.Join(filepath.Dir(destination), ".fleet-transfer-link-*"))
}

func TestCommitRejectsPartialSymlinkSwapAtLink(t *testing.T) {
	target, destination, data := targetReadyToCommit(t)
	defer target.close()
	originalLink := linkTargetFile
	t.Cleanup(func() { linkTargetFile = originalLink })

	originalPath := target.partial + ".hashed"
	victim := filepath.Join(filepath.Dir(destination), "victim.bin")
	victimData := []byte("victim must survive")
	if err := os.WriteFile(victim, victimData, 0o600); err != nil {
		t.Fatal(err)
	}
	var injected error
	linkTargetFile = func(source, destination string) error {
		if err := os.Rename(source, originalPath); err != nil {
			return err
		}
		if err := os.Symlink(victim, source); err != nil {
			injected = err
			return err
		}
		return os.Link(source, destination)
	}

	err := target.commit()
	if injected != nil {
		t.Skipf("symlink swap unavailable: %v", injected)
	}
	assertErrorCode(t, err, "unsafe_target")
	assertMissing(t, destination)
	assertFile(t, victim, victimData)
	assertFile(t, originalPath, data)
	info, statErr := os.Lstat(target.partial)
	if statErr != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("swapped partial symlink was removed or changed: info=%v err=%v", info, statErr)
	}
	assertNoGlob(t, filepath.Join(filepath.Dir(destination), ".fleet-transfer-link-*"))
}

func TestCommitPreservesDestinationReplacedAfterLink(t *testing.T) {
	target, destination, data := targetReadyToCommit(t)
	defer target.close()
	originalHook := afterTargetFileLink
	t.Cleanup(func() { afterTargetFileLink = originalHook })

	createdLink := destination + ".created-link"
	foreign := []byte("replacement must not be deleted")
	afterTargetFileLink = func(path string) {
		if err := os.Rename(path, createdLink); err != nil {
			t.Errorf("move created link: %v", err)
			return
		}
		if err := os.WriteFile(path, foreign, 0o600); err != nil {
			t.Errorf("install replacement: %v", err)
		}
	}

	assertErrorCode(t, target.commit(), "unsafe_target")
	assertFile(t, destination, foreign)
	assertFile(t, createdLink, data)
	assertFile(t, target.partial, data)
	assertNoGlob(t, filepath.Join(filepath.Dir(destination), ".fleet-transfer-link-*"))
}

func TestSymlinksAreRejected(t *testing.T) {
	dir := t.TempDir()
	realSource := filepath.Join(dir, "source.txt")
	if err := os.WriteFile(realSource, []byte("source"), 0o600); err != nil {
		t.Fatal(err)
	}
	sourceLink := filepath.Join(dir, "source-link.txt")
	if err := os.Symlink(realSource, sourceLink); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	_, err := openSource(sourceInput{Path: sourceLink, ChunkSize: transportChunk})
	assertErrorCode(t, err, "unsafe_source")

	destination := filepath.Join(dir, "destination.txt")
	if err := os.Symlink(realSource, destination); err != nil {
		t.Fatal(err)
	}
	manifest := manifestFor("source.txt", []byte("source"), transportChunk)
	_, err = openTarget(targetRequest(destination, manifest))
	assertErrorCode(t, err, "unsafe_target")

	if err := os.Remove(destination); err != nil {
		t.Fatal(err)
	}
	partial, _ := transferPaths(destination)
	if err := os.Symlink(realSource, partial); err != nil {
		t.Fatal(err)
	}
	_, err = openTarget(targetRequest(destination, manifest))
	assertErrorCode(t, err, "unsafe_target")
}

func TestPeerStdioABITransfersOpaqueData(t *testing.T) {
	dir := t.TempDir()
	data := patternedBytes(transportChunk*2 + 73)
	sourcePath := filepath.Join(dir, "source.bin")
	if err := os.WriteFile(sourcePath, data, 0o600); err != nil {
		t.Fatal(err)
	}

	var sourceInputBytes bytes.Buffer
	writeTestControl(t, &sourceInputBytes, openWithInput(t, "prepare_source", sourceInput{Path: sourcePath, ChunkSize: transportChunk}))
	writeTestPeer(t, &sourceInputBytes, peerMessage{V: protocolVersion, Type: "resume", ResumeOffset: offset(0), PrefixSHA256: emptyDigest()})
	for offset := 0; offset < len(data); offset += transportChunk {
		length := transportChunk
		if len(data)-offset < length {
			length = len(data) - offset
		}
		writeTestPeer(t, &sourceInputBytes, peerMessage{V: protocolVersion, Type: "ack", Offset: offsetPtr(int64(offset + length))})
	}
	writeTestPeer(t, &sourceInputBytes, peerMessage{V: protocolVersion, Type: "complete"})
	var sourceOutput bytes.Buffer
	if err := runSession(&sourceInputBytes, &sourceOutput); err != nil {
		t.Fatal(err)
	}

	sourceFrames := newFrameReader(&sourceOutput)
	var ready localMessage
	if err := sourceFrames.control(&ready); err != nil {
		t.Fatal(err)
	}
	if ready.Type != "status" || ready.Status != "ready" {
		t.Fatalf("unexpected source ready frame: %+v", ready)
	}
	var targetInputBytes bytes.Buffer
	destination := filepath.Join(dir, "received.bin")
	target := targetRequest(destination, manifestFor("source.bin", data, transportChunk))
	writeTestControl(t, &targetInputBytes, openWithInput(t, "prepare_target", targetOpenFromInput(target)))
	manifestFrame, err := sourceFrames.next()
	if err != nil || manifestFrame.kind != frameKindData {
		t.Fatalf("manifest frame = %+v, err = %v", manifestFrame, err)
	}
	writeTestFrame(t, &targetInputBytes, manifestFrame)
	for offset := 0; offset < len(data); offset += transportChunk {
		metadata, err := sourceFrames.next()
		if err != nil || metadata.kind != frameKindData {
			t.Fatalf("chunk metadata frame = %+v, err = %v", metadata, err)
		}
		payload, err := sourceFrames.next()
		if err != nil || payload.kind != frameKindData || len(payload.payload) > maxDataFrame {
			t.Fatalf("chunk DATA frame = %+v, err = %v", payload, err)
		}
		writeTestFrame(t, &targetInputBytes, metadata)
		writeTestFrame(t, &targetInputBytes, payload)
	}
	commit, err := sourceFrames.next()
	if err != nil || commit.kind != frameKindData {
		t.Fatalf("commit frame = %+v, err = %v", commit, err)
	}
	writeTestFrame(t, &targetInputBytes, commit)
	var sourceComplete localMessage
	if err := sourceFrames.control(&sourceComplete); err != nil || sourceComplete.Status != "complete" {
		t.Fatalf("source complete = %+v, err = %v", sourceComplete, err)
	}

	var targetOutput bytes.Buffer
	if err := runSession(&targetInputBytes, &targetOutput); err != nil {
		t.Fatal(err)
	}
	targetFrames := newFrameReader(&targetOutput)
	var targetReady localMessage
	if err := targetFrames.control(&targetReady); err != nil {
		t.Fatal(err)
	}
	if targetReady.Status != "ready" {
		t.Fatalf("unexpected target ready frame: %+v", targetReady)
	}
	resumeFrame, err := targetFrames.next()
	if err != nil || resumeFrame.kind != frameKindData {
		t.Fatalf("target resume frame = %+v, err = %v", resumeFrame, err)
	}
	var resume peerMessage
	if err := decodeStrict(resumeFrame.payload, &resume, "resume"); err != nil || resume.Type != "resume" || resume.ResumeOffset == nil || *resume.ResumeOffset != 0 || resume.PrefixSHA256 != emptyDigest() {
		t.Fatalf("target resume = %+v, err = %v", resume, err)
	}
	wantOffset := int64(0)
	for wantOffset < int64(len(data)) {
		ackFrame, err := targetFrames.next()
		if err != nil || ackFrame.kind != frameKindData {
			t.Fatalf("target ack frame = %+v, err = %v", ackFrame, err)
		}
		var ack peerMessage
		if err := decodeStrict(ackFrame.payload, &ack, "ack"); err != nil {
			t.Fatal(err)
		}
		step := int64(transportChunk)
		if int64(len(data))-wantOffset < step {
			step = int64(len(data)) - wantOffset
		}
		wantOffset += step
		if ack.Type != "ack" || ack.Offset == nil || *ack.Offset != wantOffset {
			t.Fatalf("unexpected target ack frame: %+v, want offset %d", ack, wantOffset)
		}
	}
	completeFrame, err := targetFrames.next()
	if err != nil || completeFrame.kind != frameKindData {
		t.Fatalf("target complete peer frame = %+v, err = %v", completeFrame, err)
	}
	var complete peerMessage
	if err := decodeStrict(completeFrame.payload, &complete, "complete"); err != nil || complete.Type != "complete" {
		t.Fatalf("unexpected target complete frame: %+v, err = %v", complete, err)
	}
	var targetComplete localMessage
	if err := targetFrames.control(&targetComplete); err != nil || targetComplete.Status != "complete" {
		t.Fatalf("unexpected target local completion: %+v, err = %v", targetComplete, err)
	}
	assertFile(t, destination, data)
}

func TestManifestDeclaresPeerRuntimeAndBothOnceApproval(t *testing.T) {
	got := manifest()
	if got["schema_version"] != 1 || got["id"] != "fleet.transfer" || got["protocol"] != protocolName || got["runtime"] != "peer" {
		t.Fatalf("unexpected manifest: %#v", got)
	}
	actions, ok := got["approval_actions"].([]string)
	if !ok || len(actions) != 2 || actions[0] != "prepare_source" || actions[1] != "prepare_target" {
		t.Fatalf("approval actions = %#v", got["approval_actions"])
	}
	protocols, ok := got["peer_protocols"].([]any)
	if !ok || len(protocols) != 1 {
		t.Fatalf("peer protocols = %#v", got["peer_protocols"])
	}
	protocol, ok := protocols[0].(map[string]any)
	if !ok || protocol["id"] != "fleet.transfer.v2" || protocol["abi"] != protocolName || protocol["transport"] != "direct_ordered" || protocol["approval"] != "both_once" {
		t.Fatalf("peer protocol = %#v", protocols[0])
	}
	raw, err := os.ReadFile("fleet-plugin.json")
	if err != nil {
		t.Fatal(err)
	}
	var fileManifest map[string]any
	if err := json.Unmarshal(raw, &fileManifest); err != nil {
		t.Fatal(err)
	}
	if fileManifest["schema_version"] != float64(1) || fileManifest["version"] != version || fileManifest["runtime"] != "peer" {
		t.Fatalf("fleet-plugin.json = %#v", fileManifest)
	}
}

func TestFLPPFrameLimitsAndHeaderValidation(t *testing.T) {
	var output bytes.Buffer
	writer := newFrameWriter(&output)
	if err := writer.data(make([]byte, maxDataFrame)); err != nil {
		t.Fatal(err)
	}
	assertErrorCode(t, writer.data(make([]byte, maxDataFrame+1)), "frame_too_large")
	assertErrorCode(t, writer.control(map[string]string{"value": string(make([]byte, maxControlFrame))}), "frame_too_large")

	encoded := output.Bytes()
	encoded[6] = 1
	_, err := newFrameReader(bytes.NewReader(encoded)).next()
	assertErrorCode(t, err, "protocol_error")

	var oversized [frameHeaderSize]byte
	copy(oversized[:4], frameMagic[:])
	oversized[4] = peerABIVersion
	oversized[5] = frameKindData
	binary.BigEndian.PutUint32(oversized[8:12], maxDataFrame+1)
	_, err = newFrameReader(bytes.NewReader(oversized[:])).next()
	assertErrorCode(t, err, "frame_too_large")
}

func TestLocalErrorStatusMatchesGenericPeerABI(t *testing.T) {
	var input, output bytes.Buffer
	writeTestControl(t, &input, openWithInput(t, "unknown", map[string]any{}))
	if err := runSession(&input, &output); err == nil {
		t.Fatal("unknown action unexpectedly succeeded")
	}
	var status struct {
		V      int    `json:"v"`
		Type   string `json:"type"`
		Status string `json:"status"`
		Code   string `json:"code"`
		Error  string `json:"error"`
	}
	if err := newFrameReader(&output).control(&status); err != nil {
		t.Fatal(err)
	}
	if status.V != 1 || status.Type != "status" || status.Status != "error" || status.Code != "unknown_action" || status.Error == "" {
		t.Fatalf("error status = %#v", status)
	}
}

func TestOpenPeerContextRejectsUnknownFields(t *testing.T) {
	var input, output bytes.Buffer
	writeTestControl(t, &input, map[string]any{
		"v":      int(peerABIVersion),
		"type":   "open",
		"action": "prepare_source",
		"input":  map[string]any{"path": "/unused"},
		"peer": map[string]any{
			"kind":       "device",
			"id":         "peer-test",
			"unexpected": true,
		},
	})
	if err := runSession(&input, &output); err == nil {
		t.Fatal("open with an unknown peer field unexpectedly succeeded")
	}
	var status localMessage
	if err := newFrameReader(&output).control(&status); err != nil {
		t.Fatal(err)
	}
	if status.Status != "error" || status.Code != "invalid_request" || !strings.Contains(status.Error, "unknown field") {
		t.Fatalf("error status = %#v", status)
	}
}

func TestChunkSizeIsFixed(t *testing.T) {
	if _, err := normalizedChunk(transportChunk); err != nil {
		t.Fatal(err)
	}
	if _, err := normalizedChunk(256 << 10); err == nil {
		t.Fatal("peer-selected chunk size was accepted")
	}
}

func transferDirect(t *testing.T, data []byte, chunkSize int) string {
	t.Helper()
	dir := t.TempDir()
	sourcePath := filepath.Join(dir, "source.bin")
	if err := os.WriteFile(sourcePath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	source, err := openSource(sourceInput{Path: sourcePath, ChunkSize: chunkSize})
	if err != nil {
		t.Fatal(err)
	}
	defer source.close()
	destination := filepath.Join(dir, "destination.bin")
	target, err := openTarget(targetRequest(destination, source.manifest))
	if err != nil {
		t.Fatal(err)
	}
	defer target.close()
	writeRemaining(t, source, target)
	if err := target.commit(); err != nil {
		t.Fatal(err)
	}
	return destination
}

func targetReadyToCommit(t *testing.T) (*targetFile, string, []byte) {
	t.Helper()
	data := patternedBytes(transportChunk + 17)
	destination := filepath.Join(t.TempDir(), "destination.bin")
	manifest := manifestFor("source.bin", data, transportChunk)
	target, err := openTarget(targetRequest(destination, manifest))
	if err != nil {
		t.Fatal(err)
	}
	for next := int64(0); next < int64(len(data)); {
		length := transportChunk
		if remaining := len(data) - int(next); remaining < length {
			length = remaining
		}
		payload := data[next : next+int64(length)]
		digest := sha256.Sum256(payload)
		if err := target.writeChunk(next, payload, hex.EncodeToString(digest[:])); err != nil {
			t.Fatal(err)
		}
		next += int64(length)
	}
	return target, destination, data
}

func targetCommitStream(t *testing.T, input targetInput, data []byte) []byte {
	t.Helper()
	var stream bytes.Buffer
	writeTestControl(t, &stream, openWithInput(t, "prepare_target", targetOpenFromInput(input)))
	writeTestPeer(t, &stream, peerMessage{V: protocolVersion, Type: "manifest", Manifest: &input.Manifest})
	for next := 0; next < len(data); next += transportChunk {
		length := transportChunk
		if remaining := len(data) - next; remaining < length {
			length = remaining
		}
		payload := data[next : next+length]
		digest := sha256.Sum256(payload)
		writeTestPeer(t, &stream, peerMessage{V: protocolVersion, Type: "chunk", Offset: offset(int64(next)), Length: length, SHA256: hex.EncodeToString(digest[:])})
		writeTestData(t, &stream, payload)
	}
	writeTestPeer(t, &stream, peerMessage{V: protocolVersion, Type: "commit", SHA256: input.Manifest.SHA256})
	return stream.Bytes()
}

type failFromWrite struct {
	bytes.Buffer
	writes int
	failAt int
}

func (w *failFromWrite) Write(value []byte) (int, error) {
	w.writes++
	if w.writes >= w.failAt {
		return 0, io.ErrClosedPipe
	}
	return w.Buffer.Write(value)
}

func writeRemaining(t *testing.T, source *sourceFile, target *targetFile) {
	t.Helper()
	for offset := target.state.VerifiedOffset; offset < source.manifest.Size; offset = target.state.VerifiedOffset {
		length := source.manifest.ChunkSize
		if remaining := source.manifest.Size - offset; remaining < int64(length) {
			length = int(remaining)
		}
		payload, digest, err := source.chunk(offset, length)
		if err != nil {
			t.Fatal(err)
		}
		if err := target.writeChunk(offset, payload, digest); err != nil {
			t.Fatal(err)
		}
	}
}

func patternedBytes(length int) []byte {
	data := make([]byte, length)
	for i := range data {
		data[i] = byte((i*31 + 17) % 251)
	}
	return data
}

func manifestFor(name string, data []byte, chunkSize int) fileManifest {
	digest := sha256.Sum256(data)
	return fileManifest{Name: name, Size: int64(len(data)), SHA256: hex.EncodeToString(digest[:]), ChunkSize: chunkSize}
}

func targetRequest(destination string, manifest fileManifest) targetInput {
	return targetInput{
		Directory:    filepath.Dir(destination),
		Name:         filepath.Base(destination),
		Manifest:     manifest,
		TransferID:   "test-transfer-1",
		SourceSHA256: hashText("test-source-binding"),
	}
}

func hashText(value string) string {
	digest := sha256.Sum256([]byte(value))
	return hex.EncodeToString(digest[:])
}

func assertErrorCode(t *testing.T, err error, code string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected %s error", code)
	}
	var transfer *transferError
	if !errors.As(err, &transfer) || transfer.code != code {
		t.Fatalf("error = %v, want code %s", err, code)
	}
}

func assertFile(t *testing.T, path string, want []byte) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("file content mismatch: got %d bytes, want %d", len(got), len(want))
	}
}

func assertMissing(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("%s still exists or cannot be inspected: %v", path, err)
	}
}

func assertNoGlob(t *testing.T, pattern string) {
	t.Helper()
	matches, err := filepath.Glob(pattern)
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 0 {
		t.Fatalf("unexpected files matching %s: %v", pattern, matches)
	}
}

func openWithInput(t *testing.T, action string, input any) localMessage {
	t.Helper()
	raw, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	return localMessage{
		V: int(peerABIVersion), Type: "open", Action: action, Input: raw,
		Peer: &peerContext{Kind: "device", ID: "peer-test", Name: "Peer"},
	}
}

func writeTestControl(t *testing.T, w io.Writer, value any) {
	t.Helper()
	if err := newFrameWriter(w).control(value); err != nil {
		t.Fatal(err)
	}
}

func writeTestPeer(t *testing.T, w io.Writer, value peerMessage) {
	t.Helper()
	if err := newFrameWriter(w).peer(value); err != nil {
		t.Fatal(err)
	}
}

func writeTestData(t *testing.T, w io.Writer, value []byte) {
	t.Helper()
	if err := newFrameWriter(w).data(value); err != nil {
		t.Fatal(err)
	}
}

func writeTestFrame(t *testing.T, w io.Writer, value frame) {
	t.Helper()
	if err := newFrameWriter(w).frame(value.kind, value.payload); err != nil {
		t.Fatal(err)
	}
}

func targetOpenFromInput(input targetInput) targetOpenInput {
	return targetOpenInput{
		Directory:    input.Directory,
		Name:         input.Name,
		TransferID:   input.TransferID,
		SourceSHA256: input.SourceSHA256,
	}
}

func offsetPtr(value int64) *int64 { return &value }
