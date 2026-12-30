# Architecture

KeePassXC MCP Server is a PHP application on the Enchilada Framework 3.0. It
exposes KeePassXC's browser integration protocol as MCP tools over stdio and
ships as a single PHAR archive.

## Layering

- `bin/keepassxc-mcp` is the composition root. It loads the framework
  bootstrap, builds typed configuration, creates the protocol client, wires the
  MCP server and stdio transport, and registers the tool classes.
- `classes/KeePassXCMcp/Config/AppConfig.class.php` reads typed settings from
  `Enchilada\Config\IniConfig` (including the `KEEPASSXC_*` environment overlay)
  and applies CLI overrides.
- `tools/KeepassTools.php` contains the eight MCP tool methods marked with
  `#[McpTool]`; `includes/mcp.inc.php` is the canonical EnchiladaMCP tool
  discovery include.
- `classes/KeePassXCMcp/Protocol/Client.class.php` implements the KeePassXC
  browser protocol: connection lifecycle, key exchange, NaCl box encryption,
  association reuse, error classification, and action methods.
- `classes/KeePassXCMcp/Protocol/SocketTransport.class.php` handles
  newline-framed JSON over Unix domain sockets or TCP with response deadlines
  and a bounded message size.
- `classes/KeePassXCMcp/Protocol/IdentityStore.class.php` loads and atomically
  writes the persistent association identity.
- `classes/KeePassXCMcp/Protocol/Crypto.class.php` wraps sodium box operations
  compatible with PyNaCl / `crypto_box_easy`.
- `libraries/EnchiladaMCP`, `libraries/Enchilada/Tortilla`, and
  `libraries/Enchilada/Comal` are vendored from the canonical Enchilada
  repositories.

## Association lifecycle

The identity file is the source of truth for an association. Its default path
is `~/.local/share/keepassxc-mcp/identity.json`, the same path the previous
Python server used.

1. On the first operation that needs an association, if no identity file
   exists, the client sends `associate`. KeePassXC prompts the user once for a
   connection name and stores the public key. On success the identity (`id`,
   `idKey`, `secretKey`) is written atomically with mode 0600.
2. On later processes, the identity file is loaded and validated with
   `test-associate`. The result is cached per connection, so further tool calls
   on the same connection do not repeat `test-associate`.
3. The client never calls `associate` automatically while an identity file
   exists:
   - `test-associate` error code 1 (database not opened or locked) raises a
     clear error and keeps the identity file.
   - `test-associate` error code 8 (stored key not recognized by the active
     database) raises a clear error and keeps the identity file.
   - transport errors reconnect and re-run `test-associate` with the same
     identity.
   - an identity file that exists but cannot be parsed fails closed instead of
     being treated as missing.
4. Only an explicit `associate` tool call sends a new `associate` request. The
   new identity replaces the file only after KeePassXC confirms it; a cancelled
   or failed attempt leaves the previous file unchanged.

This fixes the previous behavior where `test_associate()` treated every failure
(for example a locked database or a transient error) as an invalid association
and immediately called `associate()`, generating new keys and prompting the
user again.

## Protocol notes

- Frames are parsed as concatenated JSON objects from the socket stream, with
  leftover bytes kept for the next read. Responses are matched to the
  requested `action`; unsolicited `database-locked`/`database-unlocked`
  broadcasts and the empty `{}` acknowledgement before KeePassXC's
  asynchronous `generate-password` result are skipped. The password result is
  awaited on the same connection until the dialog is applied or cancelled.
- Key exchange uses `change-public-keys`; every encrypted request carries
  `action`, `message`, `nonce`, and `clientID`. Responses are decrypted using
  the nonce returned by KeePassXC.
- Error replies from KeePassXC are unencrypted top-level objects with
  `errorCode` and `error`. Error code 1 maps to `DatabaseNotOpenException`,
  error code 8 to `AssociationFailedException`, and associate cancellation
  (code 6) to `AssociationCancelledException`.
- `generate_password` sends an encrypted request containing a `requestID`, as
  expected by current KeePassXC releases.
- `lock_database` does not require an association and treats "Database not
  opened" as an already locked database.
- Socket detection checks the current KeePassXC runtime directory locations
  (`$XDG_RUNTIME_DIR/app/org.keepassxc.KeePassXC/org.keepassxc.KeePassXC.BrowserServer`
  and its legacy symlink) as well as traditional `kpxc_server` paths, then
  falls back to TCP loopback.

## Scale model

This process is an MCP stdio server launched by an MCP host, not a shared
network listener. Execution model and scaling properties:

- **Execution model:** one process per MCP client session, with serialized
  JSON-RPC requests. Scaling across sessions is process isolation driven by the
  MCP host across cores and hosts; there is no shared server loop or shared
  mutable state between sessions.
- **Hot path:** connection state, session keys, and the cached association flag
  are process-local. There are no locks, shared maps, or global counters. NaCl
  box operations run per protocol message and are bounded by the message size
  limit (2 MiB).
- **Shared resources:** KeePassXC's browser socket serializes requests on its
  side; each process keeps one connection per session. The identity file is
  read during association setup and written only on association; normal tool
  calls do not write it. Logging is opt-in file append.
- **Blocking and liveness:** the stdio transport and reactor are owned by the
  canonical Tortilla library and Comal reactor (libev or libevent2 when the
  corresponding extension is installed; the library's stream_select backend is
  a fallback). Tool dispatch performs synchronous,
  deadline-bounded KeePassXC socket I/O inside the dispatched call; Tortilla
  serializes tool calls so no concurrent tool request shares the loop during a
  call, and the configured timeout bounds the wait. Stdio reactor mode can
  answer liveness traffic out of band where the library supports it.
- **Remote deployment:** the process is stateless beyond the identity file.
  KeePassXC on another host is reached through the Windows bridge or a TCP
  forwarder; no server-side state is required.
- **Limits and overload:** one in-flight tool call per session, bounded response
  timeout, bounded protocol message size, and no unbounded queues. Failure to
  connect or reach KeePassXC returns an explicit tool error.

## Vendored sources

| Source | Commit | Vendored location |
| --- | --- | --- |
| Enchilada Framework (`master`) | `4d6855cebbd508017a92a642722f34ecc8a9dd15` | `system/bootstrap.inc.php`, `system/autoload.inc.php`, `system/app.conf.php` template |
| Enchilada Framework (`feature/iniconfig`) | `8113edb43a8b54e7fc41e3c79300ee7e248ed233` | `classes/Enchilada/Config/IniConfig.class.php` |
| Enchilada Extras (`master`) | `a5da6bff1dd938f3962572e95c5710f4112f9881` | `libraries/EnchiladaMCP/*.class.php`, `includes/mcp.inc.php` |
| Enchilada Tortilla (`master`) | `eee6788fec0a8a427817ba23e933be8cd96fc7ea` | `libraries/Enchilada/Tortilla/{StdioTransport,EventLoop,ComalEventLoop}.php` |
| Enchilada Comal (`master`) | `ee40316890c08fc80ff57c2ff6d425b95e9400b3` | `libraries/Enchilada/Comal/*.php` |

`includes/settings.inc.php` is the shared interim settings component with one
PHAR portability fix: `realpath()` returns false for `phar://` paths, so the
override loader keeps the stream path when `realpath()` fails. This lets the
`settings-*.inc.php` environment overlay load inside the PHAR.

## Tests

- `phpunit` runs the unit and protocol tests against a fake KeePassXC server
  (`tests/fixtures/fake-kpxc-server.php`) over a real Unix socket, including
  NaCl vector compatibility and no-re-association regression tests.
- `php tests/phar-smoke.php` runs the built PHAR twice from a clean directory
  with only environment configuration and verifies the first process associates
  once while the second reuses the identity.
