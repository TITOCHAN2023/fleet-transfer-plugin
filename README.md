# Fleet Transfer Plugin

`fleet.transfer` is Fleet's official, MIT-licensed file-system adapter for direct file transfers. It prepares one regular source file for streaming and writes one received file safely. The Fleet client, Tool, and Hub remain responsible for authentication, user consent, peer selection, WebRTC negotiation, encryption, transport, and cancellation.

The plugin deliberately does **not** implement a relay and does not send file bytes through Fleet's HTTP, WebSocket, Worker, or Durable Object paths.

## What it guarantees

- One file per session; no directory traversal or implicit archive extraction.
- Absolute source and destination paths.
- Source is a regular file, never a symbolic link, and stays open on the same file descriptor from pre-hash through streaming.
- SHA-256 for the complete file and every chunk.
- A fixed 32 KiB chunk size and bounded memory.
- A `0600` partial file and resume sidecar in the destination directory.
- Resume only from a verified chunk boundary; modified partial data is rejected.
- Existing destinations and destination symlinks are never overwritten.
- Final `fsync` followed by an atomic, no-clobber publish on file systems that support hard links.
- Explicit `cancel` removes only resume files whose identity and sidecar binding still match; process interruption keeps resumable data.

## Fleet integration

Both actions must always require explicit approval on the device, even when the device's general permit is `allow`:

- `prepare_source`: show the source path, peer, size, and full SHA-256 before transfer.
- `prepare_target`: show the local directory/name, peer, size, and no-overwrite policy before transfer.

Fleet core passes `source` as an opaque, lowercase SHA-256 binding. It must never pass a raw device or account identifier; the sidecar stores only that digest.

The process speaks [`fleet.plugin.stream.v1`](PROTOCOL.md) over stdin/stdout. Stdout is a framed stream, not the legacy one-request/one-response plugin ABI.

```bash
go test ./...
go build ./...
go run . manifest
```

Build all release assets on Unix/macOS:

```bash
./scripts/build.sh
```

Or on Windows PowerShell:

```powershell
./scripts/build.ps1
```

## Status

Version `0.1.0` defines and tests the local streaming adapter. It is not useful by itself: Fleet core must connect two approved plugin sessions over an authenticated, encrypted, peer-to-peer transport.

## License

MIT
