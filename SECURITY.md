# Security model

## Trust boundary

This binary is a narrow file-system adapter. It trusts Fleet core to authenticate the account and peers, obtain fresh scoped signaling credentials, establish an encrypted transport, and show an explicit approval dialog on **both** devices. The plugin manifest marks both `prepare_source` and `prepare_target` as `approval_actions`; a host must not downgrade them because its general command permit is `allow`.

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
- Resume state is bound to the exact transfer ID and source identity. Fleet also compares the target's verified-prefix hash with a hash produced from the source's original open descriptor.
- Data is synced before the verified offset is advanced. Resume re-verifies the whole acknowledged prefix.
- Commit re-hashes the complete file and syncs it before publication.
- Publication uses a same-directory hard link followed by unlink. This provides atomic visibility and no-clobber behavior without the overwrite semantics of portable `rename`. If the file system does not support hard links, commit fails safely and leaves resumable state.

The plugin does not resolve or forbid symlinks in ancestor directories because legitimate absolute paths commonly contain them (for example `/var` on macOS). Fleet must display the cleaned absolute path exactly as passed to the plugin.

## Deliberate exclusions

- No directories, recursive walking, archives, sparse-file preservation, extended attributes, ACL copying, or executable-bit preservation.
- No overwrite flag.
- No HTTP, WebSocket, Worker, Durable Object, TURN, or other fallback relay.
- No credentials, device IDs, account IDs, or peer identities stored in sidecars.
- No promise that direct P2P connectivity exists through every NAT. Transport failure must be reported, not silently relayed.

## Reporting

Please report security issues privately to the repository owner rather than opening a public issue with sensitive paths or data.
