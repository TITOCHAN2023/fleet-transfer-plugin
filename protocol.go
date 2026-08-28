package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	protocolName    = "fleet.plugin.stream.v1"
	protocolVersion = 1
	transportChunk  = 32 << 10
	maxHeader       = 64 << 10
	maxSafeInteger  = int64(1<<53 - 1)
)

type request struct {
	V      int             `json:"v"`
	Action string          `json:"action"`
	Input  json.RawMessage `json:"input"`
}

type sourceInput struct {
	Path      string `json:"path"`
	ChunkSize int    `json:"chunk_size,omitempty"`
}

type targetInput struct {
	Directory  string       `json:"directory"`
	Name       string       `json:"name"`
	Manifest   fileManifest `json:"manifest"`
	TransferID string       `json:"transfer_id"`
	// SourceSHA256 is an opaque binding supplied by Fleet core. It must be the
	// SHA-256 of Fleet's source identity binding, never a raw device ID.
	SourceSHA256 string `json:"source"`
}

type fileManifest struct {
	Name      string `json:"name"`
	Size      int64  `json:"size"`
	SHA256    string `json:"sha256"`
	ChunkSize int    `json:"chunk_size"`
}

type control struct {
	V      int    `json:"v"`
	Type   string `json:"type"`
	Offset int64  `json:"offset,omitempty"`
	Length int    `json:"length,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
}

type message struct {
	V            int           `json:"v"`
	Type         string        `json:"type"`
	Manifest     *fileManifest `json:"manifest,omitempty"`
	ResumeOffset *int64        `json:"resume_offset,omitempty"`
	Offset       *int64        `json:"offset,omitempty"`
	Length       int           `json:"length,omitempty"`
	SHA256       string        `json:"sha256,omitempty"`
	PrefixSHA256 string        `json:"prefix_sha256,omitempty"`
	Path         string        `json:"path,omitempty"`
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

type frameReader struct {
	reader *bufio.Reader
}

func newFrameReader(r io.Reader) *frameReader {
	return &frameReader{reader: bufio.NewReaderSize(r, maxHeader)}
}

func (r *frameReader) header(dst any) error {
	line, err := r.reader.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		return problem("invalid_request", "header exceeds %d bytes", maxHeader)
	}
	if err != nil {
		if errors.Is(err, io.EOF) && len(line) == 0 {
			return io.EOF
		}
		return problem("invalid_request", "read header: %v", err)
	}
	line = bytes.TrimSpace(line)
	if len(line) == 0 {
		return problem("invalid_request", "empty header")
	}
	decoder := json.NewDecoder(bytes.NewReader(line))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		return problem("invalid_request", "decode header: %v", err)
	}
	if err := requireJSONEnd(decoder); err != nil {
		return problem("invalid_request", "decode header: %v", err)
	}
	return nil
}

func (r *frameReader) bytes(dst []byte) error {
	if _, err := io.ReadFull(r.reader, dst); err != nil {
		return problem("protocol_error", "read %d payload bytes: %v", len(dst), err)
	}
	return nil
}

type frameWriter struct {
	writer *bufio.Writer
}

func newFrameWriter(w io.Writer) *frameWriter {
	return &frameWriter{writer: bufio.NewWriterSize(w, maxHeader)}
}

func (w *frameWriter) header(value any) error {
	encoded, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if len(encoded)+1 > maxHeader {
		return problem("protocol_error", "response header exceeds %d bytes", maxHeader)
	}
	if _, err := w.writer.Write(encoded); err != nil {
		return err
	}
	if err := w.writer.WriteByte('\n'); err != nil {
		return err
	}
	return w.writer.Flush()
}

func (w *frameWriter) bytes(value []byte) error {
	if _, err := w.writer.Write(value); err != nil {
		return err
	}
	return w.writer.Flush()
}

func runSession(in io.Reader, out io.Writer) error {
	reader := newFrameReader(in)
	writer := newFrameWriter(out)

	var req request
	if err := reader.header(&req); err != nil {
		return fail(writer, err)
	}
	if req.V != protocolVersion {
		return fail(writer, problem("unsupported_version", "protocol version %d is not supported", req.V))
	}

	var err error
	switch req.Action {
	case "prepare_source":
		var input sourceInput
		if decodeErr := decodeInput(req.Input, &input); decodeErr != nil {
			err = decodeErr
		} else {
			err = serveSource(reader, writer, input)
		}
	case "prepare_target":
		var input targetInput
		if decodeErr := decodeInput(req.Input, &input); decodeErr != nil {
			err = decodeErr
		} else {
			err = serveTarget(reader, writer, input)
		}
	default:
		err = problem("unknown_action", "unknown action %q", req.Action)
	}
	if err != nil {
		return fail(writer, err)
	}
	return nil
}

func decodeInput(raw json.RawMessage, dst any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		return problem("invalid_request", "decode input: %v", err)
	}
	if err := requireJSONEnd(decoder); err != nil {
		return problem("invalid_request", "decode input: %v", err)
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
	_ = writer.header(message{
		V:    protocolVersion,
		Type: "error",
		Error: &wireError{
			Code:    errorCode(err),
			Message: err.Error(),
		},
	})
	return err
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
