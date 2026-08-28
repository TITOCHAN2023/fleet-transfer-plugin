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
