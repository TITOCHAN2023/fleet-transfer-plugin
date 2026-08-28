# Fleet Transfer protocols

## Version 0.2: `fleet.plugin.peer.v1`

Version 0.2 uses Fleet's generic peer-plugin ABI. It is a local process ABI,
not the network protocol. Fleet core starts one plugin process per endpoint and
only performs these generic operations:

1. send local lifecycle messages as `CONTROL` frames;
2. preserve the boundaries and order of `DATA` frames;
3. copy each `DATA` payload unchanged to the other approved peer session;
4. close both sessions when either endpoint or the direct transport fails.

Fleet core must not parse transfer manifests, chunks, hashes, resume offsets,
acknowledgements, or commits. Those are the private `fleet.transfer.v2`
application protocol implemented by the two plugin processes.

### FLPP framing

Every frame starts with this exact 12-byte header:

| Offset | Size | Meaning |
|---:|---:|---|
| 0 | 4 | ASCII magic `FLPP` |
| 4 | 1 | ABI version `1` |
| 5 | 1 | kind: `1` = CONTROL, `2` = DATA |
| 6 | 2 | flags, unsigned big-endian; must be zero |
| 8 | 4 | payload length, unsigned big-endian |

The header is followed by exactly `length` payload bytes. `CONTROL` payloads
are at most 64 KiB and contain one UTF-8 JSON value. `DATA` payloads are at most
32 KiB and are opaque to Fleet core. Oversized frames, unknown kinds, non-zero
flags, bad magic, and unsupported versions terminate the local session.

The direct transport for this protocol is reliable and ordered. One DATA frame
maps to one peer DATA frame; implementations must not merge or split frames.

### Local CONTROL lifecycle

The first frame sent by Fleet core is always:

```json
{"v":1,"type":"open","action":"prepare_source","input":{"path":"/absolute/source.bin","chunk_size":32768}}
```

or:

```json
{"v":1,"type":"open","action":"prepare_target","input":{"directory":"/absolute","name":"received.bin","transfer_id":"01J...","source":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}}
```

The target open request intentionally has no source manifest. The source plugin
sends it to the target plugin as peer DATA. A local cancel is
`{"v":1,"type":"cancel"}`. Plugin lifecycle output is a CONTROL message with
`type=status` and `status=ready|complete|canceled|error`. Local result fields,
such as the final destination path, are never sent to the peer.

Fleet core may add the generic display context
`"peer":{"kind":"device|tool","id":"...","name":"..."}` to `open`.
The plugin accepts only those three peer fields and does not use them for file
authorization or resume binding. Error status uses top-level string fields
`code` and `error`, matching the generic Core ABI; it is distinct from the
private transfer protocol's nested peer error object.

### Private `fleet.transfer.v2` DATA protocol

Application control messages are compact JSON values inside DATA frames and
carry `"v":2`. A file chunk uses two consecutive DATA frames: first a JSON
`chunk` message containing offset, length, and SHA-256; then exactly one opaque
binary DATA frame containing the bytes. The binary frame is never JSON-wrapped.

The ordered exchange is:

1. source → target: `manifest`;
2. target → source: `resume` with the verified offset and prefix SHA-256;
3. source verifies that prefix against its original open descriptor;
4. source → target: `chunk` metadata, then one binary chunk DATA frame;
5. target verifies, writes, syncs, persists the checkpoint, then returns `ack`;
6. repeat steps 4–5; source → target: `commit` with the whole-file SHA-256;
7. target re-hashes and no-clobber publishes, then returns `complete`.

The private messages have these shapes (hashes are abbreviated here):

```json
{"v":2,"type":"manifest","manifest":{"name":"source.bin","size":123,"sha256":"...","chunk_size":32768}}
{"v":2,"type":"resume","resume_offset":0,"prefix_sha256":"..."}
{"v":2,"type":"chunk","offset":0,"length":123,"sha256":"..."}
{"v":2,"type":"ack","offset":123}
{"v":2,"type":"commit","sha256":"..."}
{"v":2,"type":"complete"}
{"v":2,"type":"error","error":{"code":"integrity_error","message":"..."}}
{"v":2,"type":"cancel"}
```

The `chunk` JSON DATA frame is immediately followed by one binary DATA frame
whose payload length is exactly `length`. `ack.offset` is the first byte not yet
received, not the offset of the chunk that was just written.

`error` and `cancel` are also application DATA messages, so neither the Hub nor
Fleet core needs transfer-specific branches. A zero-byte file goes directly
from `resume` to `commit`. Process or transport interruption preserves verified
resume state; explicit cancellation removes only the matching partial state.

The fixed chunk size is exactly 32 KiB, which fills one maximum DATA frame.
Sizes and offsets remain at or below JavaScript's safe integer limit. Hashes are
lowercase hexadecimal SHA-256. State sidecar version 2 adds a bounded `phase`
field (`receiving`, `publishing`, or `published`). Resume sidecar version 1
remains readable as `receiving`, so a verified partial created by plugin 0.1 is
not discarded solely by this ABI upgrade.

The hidden sidecar contains the phase, destination, manifest, `transfer_id`,
opaque `source_sha256` binding, verified offset, and SHA-256 of the complete
verified prefix. During receipt the target requires an exact binding match,
re-hashes the verified prefix, rejects modifications, and truncates only an
unacknowledged tail left by an interrupted process. After atomic publication,
the sidecar remains as a `published` receipt. A new round with the exact same
binding and manifest reopens and hashes the destination, reports the full
resume offset, accepts the repeated commit, and converges to `complete`. A
missing/mismatched receipt or any content/path mismatch never grants
idempotency and never permits overwrite. If the user later removes or moves the
published destination and no partial exists, the next open may garbage-collect
only a structurally valid `published` receipt for that exact destination. The
receipt is quarantined by verified inode and destination, partial, and sidecar
paths are rechecked; any concurrent replacement fails closed and is preserved.

File-size and free-space limits are local endpoint policy, not protocol fields.
Each endpoint rejects a manifest above its configured maximum. Before creating
or resuming a partial, and periodically while receiving, the target also
requires enough locally available space for the remaining bytes plus its
configured reserve. A capacity failure is sent as private peer `error`, leaves
the last acknowledged resume checkpoint intact, and never requires a Hub or
Fleet-core branch.

Stable application and local status codes include `invalid_request`,
`unsupported_version`, `unknown_action`, `invalid_path`, `unsafe_source`,
`unsafe_target`, `source_changed`, `target_exists`, `partial_conflict`,
`file_too_large`, `insufficient_space`, `invalid_configuration`,
`protocol_error`, `integrity_error`, and `io_error`.

## Version 0.1 compatibility boundary

Version 0.1 used the separate `fleet.plugin.stream.v1` newline/raw-byte ABI in
which Fleet core drove file-specific `read`, `prefix`, chunk, acknowledgement,
and commit steps. Version 0.2 neither advertises nor accepts that ABI. Existing
hosts that still need it must pin both the 0.1 plugin binary and their old host
integration; they cannot mix either side with 0.2.

The only cross-version state compatibility is the verified resume sidecar
described above. Wire compatibility is intentionally absent. The authoritative
0.2 contract is the FLPP and private DATA protocol in this document; new Core
code must never implement the removed 0.1 file-transfer state machine.
