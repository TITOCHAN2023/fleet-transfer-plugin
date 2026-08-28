package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	protocolName            = "fleet.plugin.peer.v1"
	protocolVersion         = 2
	resumeStateVersion      = 1
	peerABIVersion     byte = 1
	frameHeaderSize         = 12
	maxControlFrame         = 64 << 10
	maxDataFrame            = 32 << 10
	transportChunk          = maxDataFrame
	maxHeader               = maxControlFrame
	maxSafeInteger          = int64(1<<53 - 1)
)

const (
	frameKindControl byte = 1
	frameKindData    byte = 2
)

var frameMagic = [4]byte{'F', 'L', 'P', 'P'}

type localMessage struct {
	V      int             `json:"v"`
	Type   string          `json:"type"`
	Action string          `json:"action,omitempty"`
	Input  json.RawMessage `json:"input,omitempty"`
	Peer   *peerContext    `json:"peer,omitempty"`
	Status string          `json:"status,omitempty"`
	Result any             `json:"result,omitempty"`
	Code   string          `json:"code,omitempty"`
	Error  string          `json:"error,omitempty"`
}

type peerContext struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
}

type sourceInput struct {
	Path      string `json:"path"`
	ChunkSize int    `json:"chunk_size,omitempty"`
}

// targetOpenInput is local policy/configuration. The file manifest deliberately
// does not appear here: it comes from the source plugin over opaque peer DATA.
type targetOpenInput struct {
	Directory  string `json:"directory"`
	Name       string `json:"name,omitempty"`
	TransferID string `json:"transfer_id"`
	// SourceSHA256 is an opaque binding supplied by Fleet core. It must be the
	// SHA-256 of Fleet's source identity binding, never a raw device ID.
	SourceSHA256 string `json:"source"`
}

type targetInput struct {
	Directory    string       `json:"directory"`
	Name         string       `json:"name"`
	Manifest     fileManifest `json:"manifest"`
	TransferID   string       `json:"transfer_id"`
	SourceSHA256 string       `json:"source"`
}

type fileManifest struct {
	Name      string `json:"name"`
	Size      int64  `json:"size"`
	SHA256    string `json:"sha256"`
	ChunkSize int    `json:"chunk_size"`
}

// peerMessage is the transfer plugin's private application protocol. Every
// value is carried inside a DATA frame, so Fleet core never needs to know what
// a manifest, checkpoint, chunk hash, acknowledgement, or commit means.
type peerMessage struct {
	V            int           `json:"v"`
	Type         string        `json:"type"`
	Manifest     *fileManifest `json:"manifest,omitempty"`
	ResumeOffset *int64        `json:"resume_offset,omitempty"`
	Offset       *int64        `json:"offset,omitempty"`
	Length       int           `json:"length,omitempty"`
	SHA256       string        `json:"sha256,omitempty"`
	PrefixSHA256 string        `json:"prefix_sha256,omitempty"`
	Error        *wireError    `json:"error,omitempty"`
}

func offset(value int64) *int64 { return &value }

type wireError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type transferError struct {
	code string
	err  error
}

func (e *transferError) Error() string { return e.err.Error() }
func (e *transferError) Unwrap() error { return e.err }

func problem(code, format string, args ...any) error {
	return &transferError{code: code, err: fmt.Errorf(format, args...)}
}

func errorCode(err error) string {
	var transfer *transferError
	if errors.As(err, &transfer) {
		return transfer.code
	}
	return "io_error"
}

type frame struct {
	kind    byte
	payload []byte
}

type frameReader struct{ reader *bufio.Reader }

func newFrameReader(r io.Reader) *frameReader {
	return &frameReader{reader: bufio.NewReaderSize(r, maxControlFrame)}
}

func (r *frameReader) next() (frame, error) {
	var header [frameHeaderSize]byte
	if _, err := io.ReadFull(r.reader, header[:]); err != nil {
		return frame{}, err
	}
	if !bytes.Equal(header[:4], frameMagic[:]) {
		return frame{}, problem("protocol_error", "invalid FLPP magic")
	}
	if header[4] != peerABIVersion {
		return frame{}, problem("unsupported_version", "FLPP version %d is not supported", header[4])
	}
	kind := header[5]
	if kind != frameKindControl && kind != frameKindData {
		return frame{}, problem("protocol_error", "invalid FLPP frame kind %d", kind)
	}
	if binary.BigEndian.Uint16(header[6:8]) != 0 {
		return frame{}, problem("protocol_error", "FLPP flags must be zero")
	}
	length := binary.BigEndian.Uint32(header[8:12])
	limit := maxDataFrame
	if kind == frameKindControl {
		limit = maxControlFrame
	}
	if length > uint32(limit) {
		return frame{}, problem("frame_too_large", "FLPP frame length %d exceeds %d", length, limit)
	}
	payload := make([]byte, int(length))
	if _, err := io.ReadFull(r.reader, payload); err != nil {
		return frame{}, problem("protocol_error", "read FLPP payload: %v", err)
	}
	return frame{kind: kind, payload: payload}, nil
}

func (r *frameReader) control(dst any) error {
	value, err := r.next()
	if err != nil {
		return err
	}
	if value.kind != frameKindControl {
		return problem("protocol_error", "expected CONTROL frame")
	}
	if err := decodeStrict(value.payload, dst, "CONTROL"); err != nil {
		return problem("invalid_request", "%v", err)
	}
	return nil
}

type frameWriter struct{ writer *bufio.Writer }

func newFrameWriter(w io.Writer) *frameWriter {
	return &frameWriter{writer: bufio.NewWriterSize(w, maxControlFrame)}
}

func (w *frameWriter) frame(kind byte, payload []byte) error {
	limit := maxDataFrame
	if kind == frameKindControl {
		limit = maxControlFrame
	} else if kind != frameKindData {
		return problem("protocol_error", "invalid FLPP frame kind %d", kind)
	}
	if len(payload) > limit {
		return problem("frame_too_large", "FLPP frame length %d exceeds %d", len(payload), limit)
	}
	var header [frameHeaderSize]byte
	copy(header[:4], frameMagic[:])
	header[4] = peerABIVersion
	header[5] = kind
	binary.BigEndian.PutUint32(header[8:12], uint32(len(payload)))
	if _, err := w.writer.Write(header[:]); err != nil {
		return err
	}
	if _, err := w.writer.Write(payload); err != nil {
		return err
	}
	return w.writer.Flush()
}

func (w *frameWriter) control(value any) error {
	encoded, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return w.frame(frameKindControl, encoded)
}

func (w *frameWriter) data(value []byte) error { return w.frame(frameKindData, value) }

func (w *frameWriter) peer(value peerMessage) error {
	encoded, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return w.data(encoded)
}

func runSession(in io.Reader, out io.Writer) error {
	reader := newFrameReader(in)
	writer := newFrameWriter(out)

	var open localMessage
	if err := reader.control(&open); err != nil {
		return fail(writer, err)
	}
	if open.V != int(peerABIVersion) {
		return fail(writer, problem("unsupported_version", "local protocol version %d is not supported", open.V))
	}
	if open.Type != "open" {
		return fail(writer, problem("invalid_request", "first CONTROL type must be open"))
	}

	var err error
	switch open.Action {
	case "prepare_source":
		var input sourceInput
		if decodeErr := decodeInput(open.Input, &input); decodeErr != nil {
			err = decodeErr
		} else {
			err = serveSource(reader, writer, input)
		}
	case "prepare_target":
		var input targetOpenInput
		if decodeErr := decodeInput(open.Input, &input); decodeErr != nil {
			err = decodeErr
		} else {
			err = serveTarget(reader, writer, input)
		}
	default:
		err = problem("unknown_action", "unknown action %q", open.Action)
	}
	if err != nil {
		return fail(writer, err)
	}
	return nil
}

func decodeInput(raw json.RawMessage, dst any) error {
	if len(raw) == 0 {
		return problem("invalid_request", "input is required")
	}
	if err := decodeStrict(raw, dst, "input"); err != nil {
		return problem("invalid_request", "%v", err)
	}
	return nil
}

func decodeStrict(raw []byte, dst any, label string) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		return fmt.Errorf("decode %s: %w", label, err)
	}
	if err := requireJSONEnd(decoder); err != nil {
		return fmt.Errorf("decode %s: %w", label, err)
	}
	return nil
}

func requireJSONEnd(decoder *json.Decoder) error {
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("multiple JSON values")
		}
		return err
	}
	return nil
}

func fail(writer *frameWriter, err error) error {
	_ = writer.control(localMessage{
		V:      int(peerABIVersion),
		Type:   "status",
		Status: "error",
		Code:   errorCode(err),
		Error:  err.Error(),
	})
	return err
}

func readPeer(reader *frameReader) (peerMessage, *localMessage, error) {
	value, err := reader.next()
	if err != nil {
		return peerMessage{}, nil, err
	}
	if value.kind == frameKindControl {
		var local localMessage
		if err := decodeStrict(value.payload, &local, "CONTROL"); err != nil {
			return peerMessage{}, nil, problem("invalid_request", "%v", err)
		}
		return peerMessage{}, &local, nil
	}
	var peer peerMessage
	if err := decodeStrict(value.payload, &peer, "peer DATA"); err != nil {
		return peerMessage{}, nil, problem("protocol_error", "%v", err)
	}
	if peer.V != protocolVersion {
		return peerMessage{}, nil, problem("unsupported_version", "transfer protocol version %d is not supported", peer.V)
	}
	return peer, nil, nil
}

func readPeerBytes(reader *frameReader) ([]byte, *localMessage, error) {
	value, err := reader.next()
	if err != nil {
		return nil, nil, err
	}
	if value.kind == frameKindControl {
		var local localMessage
		if err := decodeStrict(value.payload, &local, "CONTROL"); err != nil {
			return nil, nil, problem("invalid_request", "%v", err)
		}
		return nil, &local, nil
	}
	return value.payload, nil, nil
}

func canceled(local *localMessage) bool {
	return local != nil && local.V == int(peerABIVersion) && local.Type == "cancel"
}

func writeStatus(writer *frameWriter, status string, result any) error {
	return writer.control(localMessage{V: int(peerABIVersion), Type: "status", Status: status, Result: result})
}

func sendPeerError(writer *frameWriter, err error) {
	_ = writer.peer(peerMessage{
		V:     protocolVersion,
		Type:  "error",
		Error: &wireError{Code: errorCode(err), Message: err.Error()},
	})
}

func peerProblem(peer peerMessage) error {
	if peer.Error == nil || peer.Error.Code == "" || peer.Error.Message == "" {
		return problem("protocol_error", "peer sent an invalid error")
	}
	return problem(peer.Error.Code, "peer: %s", peer.Error.Message)
}

func validHash(value string) bool {
	if len(value) != sha256.Size*2 || value != strings.ToLower(value) {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == sha256.Size
}

func normalizedChunk(size int) (int, error) {
	if size == 0 {
		return transportChunk, nil
	}
	if size != transportChunk {
		return 0, problem("invalid_request", "chunk_size must be exactly %d", transportChunk)
	}
	return size, nil
}
