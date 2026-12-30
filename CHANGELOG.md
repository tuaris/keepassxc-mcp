# Changelog

## 1.0.1 - 2026-12-30

### Fixed

- `generate_password` now waits for KeePassXC's asynchronous password result
  after the initial empty acknowledgement, returns the applied password, and
  surfaces cancellation as an error without leaving a stale response on the
  connection.
- Socket framing now parses concatenated JSON objects incrementally and
  retains trailing bytes for the next read. Unsolicited
  `database-locked`/`database-unlocked` broadcasts are skipped while waiting
  for the response matching the requested action, fixing lock/unlock
  desynchronization and false association errors.
- `get_database_groups` derives the default group name from the first root
  group when KeePassXC does not send `defaultGroup`, instead of printing
  `N/A`.
- Corrected the `get_database_hash` description and instructions: KeePassXC
  hashes the root group UUID, so entry changes do not alter the hash.

## 1.0.0 - 2026-12-28

### Changed

- Rewrote the MCP server in PHP on the Enchilada Framework 3.0 using the
  EnchiladaMCP protocol library and Tortilla stdio transport.
- Distribution is a self-contained `keepassxc-mcp.phar`; the release workflow
  builds and attaches it alongside the Windows bridge installer.
- NaCl box encryption uses PHP's sodium extension and is byte-compatible with
  the previous PyNaCl implementation. The identity file format and default path
  (`~/.local/share/keepassxc-mcp/identity.json`) are unchanged, so existing
  associations carry over without a new prompt.
- Socket auto-detection now covers the current KeePassXC
  `org.keepassxc.KeePassXC.BrowserServer` locations in addition to the legacy
  `kpxc_server` paths.
- `generate_password` sends an encrypted request with a `requestID`, matching
  the current KeePassXC protocol handler.

### Fixed

- Removed automatic re-registration when an association already exists. The
  stored identity is only validated with `test-associate`; a locked database,
  an active database that does not recognize the key, or a transient
  connection failure returns an error and leaves the identity file untouched.
  Only an explicit `associate` call replaces it, and only after KeePassXC
  confirms the new association.
- A corrupt or unreadable identity file now fails closed instead of being
  treated as missing and triggering a new prompt.
- Identity writes are atomic with mode 0600; association state is cached per
  connection so every tool call does not run `test-associate` again.

### Tests and CI

- Added a PHPUnit suite covering NaCl compatibility, identity persistence,
  protocol client behavior (including regression coverage that no automatic
  `associate` call occurs), configuration overlays, and tool formatting against
  a fake KeePassXC server.
- Added a PHAR smoke test that runs the built archive from a clean directory
  with environment-only configuration and verifies single-prompt association
  reuse across two processes.
