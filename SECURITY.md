# Security model

## Trust boundary

This binary is a narrow file-system adapter. It trusts Fleet core to authenticate the account and peers, obtain fresh scoped signaling credentials, establish an encrypted transport, and show a one-time explicit approval dialog on **both** devices. The plugin manifest declares `approval: both_once` and marks both `prepare_source` and `prepare_target` as `approval_actions`; a host must not downgrade them because its general command permit is `allow`. Approval precedes plugin startup and the private transfer manifest, so it is based only on fixed action metadata plus the canonical bounded open input. Size and full SHA-256 are not available to the approval dialog and must not be represented as approved values.

Fleet core preserves and forwards bounded `fleet.plugin.peer.v1` DATA frames but does not decode the private `fleet.transfer.v2` messages inside them. Transfer-specific validation stays at the source and target plugin endpoints; adding manifest, hash, resume, chunk, acknowledgement, or commit handling to Fleet core would widen the trust boundary and is explicitly unsupported.

Fleet core must domain-separate and SHA-256 hash its source identity binding before invoking `prepare_target`. The ABI field is named `source`, but the plugin accepts only a lowercase SHA-256 digest and persists it as `source_sha256`. Raw device IDs, account IDs, and credentials are never stored.

The plugin never interprets remote paths. Each path is selected and approved on the device where it is used.

## Source safety

- The path must be absolute and its leaf must be a regular file, not a symlink.
- The plugin compares `lstat`, the opened descriptor, and a second `lstat` before proceeding.
- Pre-hashing and all chunk reads use the same open descriptor. Replacing the pathname cannot switch the transfer to another file.
- Size, identity, and modification time are checked around reads. Per-chunk and final hashes catch content changes that metadata granularity could miss.

## Target safety

- The destination leaf must not exist. Files, directories, and symlinks are rejected.
- The partial file and sidecar use deterministic hidden names in the destination directory and mode `0600`.
- Existing partials and sidecars must be regular non-symlink files and match the exact transfer manifest.
- Every received chunk is hash-checked before it is written. The fixed 32 KiB chunk size bounds memory and is not peer-negotiable.
- Both peers enforce a local file-size ceiling (10 GiB by default). Before creating or resuming a partial, and every 64 MiB while receiving, the target requires enough free space for all remaining bytes plus its local reserve (1 GiB by default). Configuration is local process state and is never peer-controlled.
- Resume state is bound to the exact transfer ID and source identity. Fleet also compares the target's verified-prefix hash with a hash produced from the source's original open descriptor.
- Data is synced before the verified offset is advanced. Resume re-verifies the whole acknowledged prefix.
- Commit re-hashes the complete file through its open descriptor and syncs it before publication. The partial pathname and descriptor must still identify that inode immediately before linking; the descriptor, partial pathname, and new destination link are checked again immediately afterward.
- Publication uses a same-directory hard link followed by unlink. This provides atomic visibility and no-clobber behavior without the overwrite semantics of portable `rename`. A path/inode/symlink swap fails safely. Cleanup removes the newly created destination link only while it still has the identity observed when `link` returned; a replacement path is never deleted. If the file system does not support hard links, commit fails safely and leaves resumable state.
- The sidecar moves through `receiving`, `publishing`, and `published`. The `published` receipt remains after success and is bound to the exact destination, transfer ID, opaque source binding, and manifest. A retry is idempotent only after the destination is reopened without following a symlink and its complete SHA-256 and inode/path stability are revalidated. Any unrelated existing file still returns `target_exists` and is never overwritten. If both destination and partial are later absent, only a structurally valid `published` receipt for that exact path may be garbage-collected. Cleanup moves the verified receipt inode into a private quarantine, rechecks destination/partial/sidecar, and uses a hard-link no-replace restore if a concurrent owner appears; it never removes a replacement path.
- Explicit cancellation closes the partial descriptor, validates the exact sidecar, checks inode identity before and after moving both files into a private same-directory quarantine, and deletes only the verified quarantined entries. A path swap or symlink causes safe failure. Ordinary interruption does not run this deletion path.

The plugin does not resolve or forbid symlinks in ancestor directories because legitimate absolute paths commonly contain them (for example `/var` on macOS). Fleet must display the cleaned absolute path exactly as passed to the plugin.

## Deliberate exclusions

- No directories, recursive walking, archives, sparse-file preservation, extended attributes, ACL copying, or executable-bit preservation.
- No overwrite flag.
- No HTTP, WebSocket, Worker, Durable Object, TURN, or other fallback relay.
- No credentials, raw device IDs, account IDs, or raw peer identities stored in sidecars. Only the opaque `source_sha256` binding is retained. Published receipts are private local bookkeeping and must not be exposed through Fleet APIs.
- No promise that direct P2P connectivity exists through every NAT. Transport failure must be reported, not silently relayed.

## Reporting

Please report security issues privately to the repository owner rather than opening a public issue with sensitive paths or data.
