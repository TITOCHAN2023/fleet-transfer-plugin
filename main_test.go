package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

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
	writeTestHeader(t, &input, requestWithInput(t, "prepare_source", sourceInput{Path: path, ChunkSize: transportChunk}))
	writeTestHeader(t, &input, control{V: protocolVersion, Type: "cancel"})
	var output bytes.Buffer
	if err := runSession(&input, &output); err != nil {
		t.Fatal(err)
	}
	frames := newFrameReader(&output)
	var ready, canceled message
	if err := frames.header(&ready); err != nil || ready.Type != "ready" {
		t.Fatalf("source ready = %+v, err = %v", ready, err)
	}
	if err := frames.header(&canceled); err != nil || canceled.Type != "canceled" {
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
	writeTestHeader(t, &stream, requestWithInput(t, "prepare_target", input))
	digest := sha256.Sum256(data[:transportChunk])
	writeTestHeader(t, &stream, control{V: protocolVersion, Type: "chunk", Offset: 0, Length: transportChunk, SHA256: hex.EncodeToString(digest[:])})
	if _, err := stream.Write(data[:transportChunk]); err != nil {
		t.Fatal(err)
	}
	writeTestHeader(t, &stream, control{V: protocolVersion, Type: "cancel"})
	var output bytes.Buffer
	if err := runSession(&stream, &output); err != nil {
		t.Fatal(err)
	}
	frames := newFrameReader(&output)
	var ready, ack, canceled message
	if err := frames.header(&ready); err != nil || ready.Type != "ready" {
		t.Fatalf("target ready = %+v, err = %v", ready, err)
	}
	if err := frames.header(&ack); err != nil || ack.Type != "ack" || ack.Offset == nil || *ack.Offset != transportChunk {
		t.Fatalf("target ack = %+v, err = %v", ack, err)
	}
	if err := frames.header(&canceled); err != nil || canceled.Type != "canceled" {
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
	writeTestHeader(t, &stream, requestWithInput(t, "prepare_target", input))
	digest := sha256.Sum256(data[:transportChunk])
	writeTestHeader(t, &stream, control{V: protocolVersion, Type: "chunk", Offset: 0, Length: transportChunk, SHA256: hex.EncodeToString(digest[:])})
	if _, err := stream.Write(data[:transportChunk]); err != nil {
		t.Fatal(err)
	}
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

func TestStreamingStdioABI(t *testing.T) {
	dir := t.TempDir()
	data := patternedBytes(transportChunk*2 + 73)
	sourcePath := filepath.Join(dir, "source.bin")
	if err := os.WriteFile(sourcePath, data, 0o600); err != nil {
		t.Fatal(err)
	}

	var sourceInputBytes bytes.Buffer
	writeTestHeader(t, &sourceInputBytes, requestWithInput(t, "prepare_source", sourceInput{Path: sourcePath, ChunkSize: transportChunk}))
	writeTestHeader(t, &sourceInputBytes, control{V: protocolVersion, Type: "prefix", Offset: 0})
	for offset := 0; offset < len(data); offset += transportChunk {
		length := transportChunk
		if len(data)-offset < length {
			length = len(data) - offset
		}
		writeTestHeader(t, &sourceInputBytes, control{V: protocolVersion, Type: "read", Offset: int64(offset), Length: length})
	}
	writeTestHeader(t, &sourceInputBytes, control{V: protocolVersion, Type: "close"})
	var sourceOutput bytes.Buffer
	if err := runSession(&sourceInputBytes, &sourceOutput); err != nil {
		t.Fatal(err)
	}

	sourceFrames := newFrameReader(&sourceOutput)
	var ready message
	if err := sourceFrames.header(&ready); err != nil {
		t.Fatal(err)
	}
	if ready.Type != "ready" || ready.Manifest == nil {
		t.Fatalf("unexpected source ready frame: %+v", ready)
	}
	var targetInputBytes bytes.Buffer
	destination := filepath.Join(dir, "received.bin")
	var sourcePrefix message
	if err := sourceFrames.header(&sourcePrefix); err != nil {
		t.Fatal(err)
	}
	if sourcePrefix.Type != "prefix" || sourcePrefix.Offset == nil || *sourcePrefix.Offset != 0 || sourcePrefix.SHA256 != emptyDigest() {
		t.Fatalf("unexpected source prefix frame: %+v", sourcePrefix)
	}
	writeTestHeader(t, &targetInputBytes, requestWithInput(t, "prepare_target", targetRequest(destination, *ready.Manifest)))
	for offset := 0; offset < len(data); offset += transportChunk {
		var chunk message
		if err := sourceFrames.header(&chunk); err != nil {
			t.Fatal(err)
		}
		payload := make([]byte, chunk.Length)
		if err := sourceFrames.bytes(payload); err != nil {
			t.Fatal(err)
		}
		if chunk.Offset == nil {
			t.Fatal("chunk frame omitted offset")
		}
		writeTestHeader(t, &targetInputBytes, control{V: protocolVersion, Type: "chunk", Offset: *chunk.Offset, Length: chunk.Length, SHA256: chunk.SHA256})
		if _, err := targetInputBytes.Write(payload); err != nil {
			t.Fatal(err)
		}
	}
	var done message
	if err := sourceFrames.header(&done); err != nil || done.Type != "done" {
		t.Fatalf("source done frame = %+v, err = %v", done, err)
	}
	writeTestHeader(t, &targetInputBytes, control{V: protocolVersion, Type: "commit"})

	var targetOutput bytes.Buffer
	if err := runSession(&targetInputBytes, &targetOutput); err != nil {
		t.Fatal(err)
	}
	targetFrames := newFrameReader(&targetOutput)
	var targetReady message
	if err := targetFrames.header(&targetReady); err != nil {
		t.Fatal(err)
	}
	if targetReady.Type != "ready" || targetReady.ResumeOffset == nil || *targetReady.ResumeOffset != 0 || targetReady.PrefixSHA256 != emptyDigest() {
		t.Fatalf("unexpected target ready frame: %+v", targetReady)
	}
	wantOffset := int64(0)
	for wantOffset < int64(len(data)) {
		var ack message
		if err := targetFrames.header(&ack); err != nil {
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
	var complete message
	if err := targetFrames.header(&complete); err != nil {
		t.Fatal(err)
	}
	if complete.Type != "complete" || complete.Path != destination {
		t.Fatalf("unexpected target complete frame: %+v", complete)
	}
	assertFile(t, destination, data)
}

func TestManifestDeclaresStreamingAndApproval(t *testing.T) {
	got := manifest()
	if got["id"] != "fleet.transfer" || got["protocol"] != protocolName {
		t.Fatalf("unexpected manifest: %#v", got)
	}
	actions, ok := got["approval_actions"].([]string)
	if !ok || len(actions) != 2 || actions[0] != "prepare_source" || actions[1] != "prepare_target" {
		t.Fatalf("approval actions = %#v", got["approval_actions"])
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

func requestWithInput(t *testing.T, action string, input any) request {
	t.Helper()
	raw, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	return request{V: protocolVersion, Action: action, Input: raw}
}

func writeTestHeader(t *testing.T, w io.Writer, value any) {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintf(w, "%s\n", encoded); err != nil {
		t.Fatal(err)
	}
}
