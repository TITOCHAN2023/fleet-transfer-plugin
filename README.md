# Fleet Transfer Plugin

`fleet.transfer` is Fleet's official, MIT-licensed peer plugin for direct file transfers. It reads one regular source file and writes one received file safely. The Fleet client, Tool, and Hub remain responsible for authentication, user consent, peer selection, direct transport negotiation, encryption, and session cancellation.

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

The process speaks the generic [`fleet.plugin.peer.v1`](PROTOCOL.md) FLPP ABI over stdin/stdout. Fleet core handles only local CONTROL lifecycle and transparently copies bounded DATA frames between the approved direct peers. The manifest, resume checkpoint, chunk metadata and bytes, hashes, acknowledgements, commit, and application errors belong to the plugin's private `fleet.transfer.v2` DATA protocol.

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

Version `0.2.0` implements the source and target endpoints on the generic peer ABI. It is not useful by itself: Fleet core must connect two approved plugin sessions over an authenticated, encrypted, reliable ordered direct transport. Version 0.1's newline/raw-byte ABI remains documented for pinned legacy hosts, but 0.2 does not advertise it.

## License

MIT
