# `fleet.plugin.stream.v1`

This protocol lets Fleet core move bytes between two plugin processes without loading the whole file into memory and without putting file bytes into JSON. It is a local process ABI, not a network protocol.

## Framing

A header is compact UTF-8 JSON followed by `\n`, with a maximum size of 64 KiB. A `chunk` header is immediately followed by exactly `length` raw bytes. There is no delimiter after the raw bytes; the next byte starts the next JSON header.

All headers carry `"v":1`. Sizes and offsets are JSON integers no larger than JavaScript's safe integer limit (`2^53-1`). Hashes are lowercase hexadecimal SHA-256.

The chunk size is fixed at 32 KiB (`32768`). The source rejects every other requested value, so a peer cannot negotiate a larger memory footprint. All non-final chunks have exactly this size.

## Source session

Fleet starts the plugin and writes:

```json
{"v":1,"action":"prepare_source","input":{"path":"/absolute/source.bin","chunk_size":32768}}
```

The plugin opens and pre-hashes the regular file, keeps that file descriptor open, then replies:

```json
{"v":1,"type":"ready","manifest":{"name":"source.bin","size":123,"sha256":"...","chunk_size":32768}}
```

Fleet requests a deterministic chunk:

```json
{"v":1,"type":"read","offset":0,"length":123}
```

The plugin replies with a header and exactly 123 raw bytes:

```json
{"v":1,"type":"chunk","offset":0,"length":123,"sha256":"..."}
```

Fleet finishes normally with `{"v":1,"type":"close"}`; the plugin checks the open file descriptor again and returns `{"v":1,"type":"done"}`. An explicit `{"v":1,"type":"cancel"}` closes the descriptor and returns `{"v":1,"type":"canceled"}`.

For resume binding, Fleet asks the already-open source descriptor to hash exactly the target's verified prefix:

```json
{"v":1,"type":"prefix","offset":32768}
```

The source replies:

```json
{"v":1,"type":"prefix","offset":32768,"sha256":"..."}
```

Fleet resumes only when this hash equals the target's `prefix_sha256`.

For a zero-byte file there are no `read` frames.

## Target session

Fleet passes the approved destination and the source manifest:

```json
{"v":1,"action":"prepare_target","input":{"directory":"/absolute","name":"received.bin","manifest":{"name":"source.bin","size":123,"sha256":"...","chunk_size":32768},"transfer_id":"01J...","source":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}}
```

The plugin creates or validates a same-directory partial file and replies with the only safe resume point:

```json
{"v":1,"type":"ready","resume_offset":0,"prefix_sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}
```

Fleet sends a chunk header followed by exactly `length` raw bytes:

```json
{"v":1,"type":"chunk","offset":0,"length":123,"sha256":"..."}
```

After chunk verification, file `fsync`, and sidecar persistence, the plugin replies:

```json
{"v":1,"type":"ack","offset":123}
```

After every byte is acknowledged, Fleet sends `{"v":1,"type":"commit"}`. The plugin re-hashes the complete partial file, syncs it, atomically publishes it without replacing an existing destination, cleans resume state, and replies:

```json
{"v":1,"type":"complete","path":"/absolute/received.bin"}
```

`close` leaves the verified partial data in place and returns both its resume offset and prefix hash.

An explicit cancellation is different:

```json
{"v":1,"type":"cancel"}
```

The target closes its descriptor, verifies that the partial file identity and exact sidecar still belong to this transfer, quarantines both entries in a same-directory private directory, then deletes them. It replies:

```json
{"v":1,"type":"canceled"}
```

If a path, symlink, inode, or sidecar changed, cancellation fails without deleting that entry. Killing or interrupting the process is not cancellation and intentionally preserves resume state.

## Resume state

The hidden sidecar contains the destination, manifest, `transfer_id`, opaque `source_sha256` binding, verified offset, and SHA-256 of the complete verified prefix. The input field is named `source` for the ABI but accepts only a lowercase 64-character SHA-256 digest; a raw device ID is invalid. On restart the plugin:

1. requires both the partial file and sidecar;
2. requires an exact destination, manifest, transfer ID, and source match;
3. re-reads the verified prefix and recomputes its normal SHA-256;
4. rejects any verified-byte modification;
5. truncates only an unacknowledged tail left by a crash.

## Errors

Errors are one JSON header, after which the process exits non-zero:

```json
{"v":1,"type":"error","error":{"code":"integrity_error","message":"..."}}
```

Stable codes include `invalid_request`, `unsupported_version`, `unknown_action`, `invalid_path`, `unsafe_source`, `unsafe_target`, `source_changed`, `target_exists`, `partial_conflict`, `protocol_error`, `integrity_error`, and `io_error`.
