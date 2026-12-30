# KeePassXC MCP Server

MCP (Model Context Protocol) server for [KeePassXC](https://keepassxc.org/) password manager. Uses the same browser integration protocol as the KeePassXC Firefox/Chrome extension, communicating over Unix domain sockets or TCP with NaCl box encryption.

Built on the [Enchilada Framework](https://buenapp.org/enchilada) 3.0 with the EnchiladaMCP protocol library and Tortilla stdio transport. Distributed as a self-contained PHP PHAR.

## Features

- **get_logins**: look up credentials by URL
- **get_totp**: retrieve TOTP codes for entries
- **set_login**: save or update credentials
- **generate_password**: generate a password via KeePassXC's generator
- **lock_database**: lock the database remotely
- **get_database_groups**: list the group/folder tree
- **get_database_hash**: get KeePassXC's database hash (root group UUID digest) and version
- **associate**: manually create a new association with the database
- **One-time association**: the first use prompts once in KeePassXC; later runs reuse the stored identity and never re-register on their own
- **PHAR deployable**: single-file distribution with no Composer runtime dependencies

## Requirements

1. **KeePassXC** running with **Browser Integration** enabled:
   - Settings > Browser Integration > Enable browser integration
   - The database must be unlocked for most operations
2. **PHP 8.4+** CLI with the `sodium` extension:
   - FreeBSD: `pkg install php84-sodium` (or the package matching your PHP version)
   - Optional: `ext-ev` or `ext-event` for reactor I/O; stdio falls back safely when unavailable
3. Optional: on Windows or remote hosts, the included TCP bridge (see below)

## Install

Download the self-contained `keepassxc-mcp.phar` from [Releases](https://pacyworld.dev/pacyworld/keepassxc-mcp/releases):

```sh
mkdir -p ~/.local/bin
curl -L -o ~/.local/bin/keepassxc-mcp.phar \
  https://pacyworld.dev/pacyworld/keepassxc-mcp/releases/latest/download/keepassxc-mcp.phar
chmod +x ~/.local/bin/keepassxc-mcp.phar
```

Run from source instead:

```sh
git clone https://pacyworld.dev/pacyworld/keepassxc-mcp.git
cd keepassxc-mcp
php bin/keepassxc-mcp --version
```

Build the PHAR locally:

```sh
php -d phar.readonly=0 bin/build-phar.php
php tests/phar-smoke.php
```

## MCP host configuration

Add to your MCP host configuration, for example `~/.codeium/windsurf/mcp_config.json`:

```json
{
  "mcpServers": {
    "keepassxc": {
      "command": "php",
      "args": ["/path/to/keepassxc-mcp.phar"]
    }
  }
}
```

### Local socket

The server auto-detects the KeePassXC browser integration socket, checking both the current `org.keepassxc.KeePassXC.BrowserServer` runtime locations and the legacy `kpxc_server` paths. Common locations:

- `$XDG_RUNTIME_DIR/app/org.keepassxc.KeePassXC/org.keepassxc.KeePassXC.BrowserServer`
- `$XDG_RUNTIME_DIR/org.keepassxc.KeePassXC.BrowserServer`
- `$XDG_RUNTIME_DIR/kpxc_server`
- `$TMPDIR/org.keepassxc.KeePassXC.BrowserServer` or `$TMPDIR/kpxc_server`
- `/run/user/<uid>/...` and `/tmp/...` variants

If no socket is found, the server falls back to TCP `127.0.0.1:19455`.

### Remote via TCP

When KeePassXC runs on another host and the MCP server runs in a VM/container, forward the socket over TCP.

**On the host** (where KeePassXC runs):

macOS:

```sh
socat TCP-LISTEN:19455,reuseaddr,fork UNIX-CONNECT:${TMPDIR}org.keepassxc.KeePassXC.BrowserServer
```

Linux:

```sh
socat TCP-LISTEN:19455,reuseaddr,fork UNIX-CONNECT:${XDG_RUNTIME_DIR}/org.keepassxc.KeePassXC.BrowserServer
```

Windows: use the native bridge described below.

Configure the MCP server:

```json
{
  "mcpServers": {
    "keepassxc": {
      "command": "php",
      "args": ["/path/to/keepassxc-mcp.phar"],
      "env": {
        "KEEPASSXC_HOST": "192.168.0.1",
        "KEEPASSXC_PORT": "19455"
      }
    }
  }
}
```

## Windows bridge

A native C bridge is included in `bridge/kpxc-bridge.c`. It runs as a **system tray application**, forwarding TCP connections to the KeePassXC named pipe (`\\.\pipe\org.keepassxc.KeePassXC.BrowserServer`). The Windows bridge is versioned separately from the PHP MCP server; the latest bridge release is v0.2.3.

**Install via the Windows installer** (recommended):

Download `kpxc-bridge-0.2.3-setup.exe` from the [v0.2.3 bridge release](https://pacyworld.dev/pacyworld/keepassxc-mcp/releases/tag/v0.2.3). The installer:

- Installs the bridge to `Program Files\KeePassXC Bridge`
- Adds a Start Menu shortcut
- Registers the bridge to start on login (HKCU Run key)
- Creates a Windows Firewall rule for the configured TCP port
- Starts the tray app immediately

**Or run the standalone binary:**

Download `kpxc-bridge.exe` from the [v0.2.3 bridge release](https://pacyworld.dev/pacyworld/keepassxc-mcp/releases/tag/v0.2.3).

```cmd
kpxc-bridge.exe                     Run as tray app (default)
kpxc-bridge.exe -console            Run in console mode (Ctrl+C to stop)
kpxc-bridge.exe -port 19455         Set TCP listen port (default: 19455)
kpxc-bridge.exe -bind 192.168.0.1   Bind to specific interface
kpxc-bridge.exe install             Add to user startup (login)
kpxc-bridge.exe uninstall           Remove from user startup
```

The tray icon indicates connection status (idle vs active) and logs to `kpxc-bridge.log` next to the executable.

**Build from source** (cross-compile from any OS with [Zig](https://ziglang.org/)):

```sh
zig cc -O2 -target x86_64-windows-gnu bridge/kpxc-bridge.c bridge/resources/kpxc-bridge.rc \
  -lws2_32 -ladvapi32 -lshell32 -luser32 -Wl,--subsystem,windows -o kpxc-bridge.exe
```

## Configuration

Configuration can come from an INI file or environment variables. Copy `config/settings.ini.sample` to `config/settings.ini` or place `settings.ini` in a directory referenced by `ENCHILADA_CONF_DIR`. Environment variables override the INI file; unset or empty variables are ignored.

### Environment Variables

| Variable | Default | Description |
|---|---|---|
| `KEEPASSXC_HOST` | *(unset)* | TCP host (enables TCP mode instead of Unix socket) |
| `KEEPASSXC_PORT` | `19455` | TCP port |
| `KEEPASSXC_SOCKET` | auto-detected | Unix domain socket path |
| `KEEPASSXC_IDENTITY` | `~/.local/share/keepassxc-mcp/identity.json` | Path to persistent association identity |
| `KEEPASSXC_TIMEOUT` | `30000` | Response timeout in milliseconds |
| `KEEPASSXC_MCP_LOG` | *(unset)* | Optional durable log file path |
| `KEEPASSXC_MCP_LOG_LEVEL` | `debug` | `debug`, `info`, or `error` |
| `KEEPASSXC_MCP_LOG_STDERR` | `0` | Set to `1` to mirror logs to stderr |
| `KEEPASSXC_MCP_IO_MODE` | `auto` | `auto`, `reactor`, or `blocking` |
| `ENCHILADA_CONF_DIR` | `config/` | External configuration directory |

The INI file also accepts `associate_timeout` (default `120000` ms) and `generate_timeout` (default `60000` ms) under `[keepassxc]`.

CLI flags: `--log=PATH`, `--log-level=LEVEL`, `--log-stderr[=BOOL]`, `--io-mode=MODE`, `--identity=PATH`, `--version`, `--help`.

## First Use and Association

On the first operation that needs an association (when no identity file exists), the server:

1. Connects to KeePassXC over the socket or TCP
2. Exchanges ephemeral session keys
3. Requests association once; KeePassXC shows a dialog asking for a connection name and confirmation
4. Saves the association identity for future sessions

From then on the stored identity is reused and validated with `test-associate`. The server **never re-registers automatically** while an identity file exists:

- If the database is locked, unlock it and retry; the identity file is kept and no prompt is shown.
- If a different database is active or the stored key is not recognized, activate the associated database and retry, or explicitly call the `associate` tool when you intend to create a new association.
- If an identity file is corrupted or unreadable, the server reports an error instead of treating it as missing and prompting again.
- The explicit `associate` tool replaces the identity only after KeePassXC confirms the new association; cancelling the dialog keeps the previous identity.
- The default identity path and file format match the previous Python server, so existing associations carry over after upgrading without another prompt.

## Security Notes

- All messages (except the initial key exchange) are encrypted with **NaCl box** (X25519 + XSalsa20-Poly1305)
- The identity file is written atomically with mode `0600`
- Session keys are ephemeral and regenerated on every connection
- The identity key is equivalent to what the browser extension stores; protect it accordingly
- If using TCP forwarding, the NaCl encryption protects the payload, but consider using SSH tunneling for defense in depth

## Donations

If you find this project useful, consider a small donation:

| Currency | Address |
|---|---|
| **BTC** | `1B6eyXVRPxdEitW5vWrUnzzXUy6o38P9wN` |
| **LTC** | `MCrnhTAHA3n6X8jUJQj9hed5CT585sJExQ` |
| **PEPE (Ᵽ)** | `Pk3WZshXxi656RNNoVuZTCERVhhv4pyPJS` |
| **DOGE** | `DQgDGexy5tJ4StbMdyGwgfyxhcAGTRrPVB` |

## Known Limitations

The keepassxc-browser protocol has no search-by-title, list-all-entries, or filter-by-group action. `get_logins` **requires a URL** and only returns entries whose URL field matches. Entries without a URL, or with a URL you don't know, cannot be discovered programmatically.

This is a protocol-level constraint: the browser integration was designed for browser extensions that always operate in the context of a URL. `keepassxc-cli` supports richer queries but requires direct access to the database file, which is incompatible with remote/TCP deployments.

If you need to look up an entry, you must know (or guess) the URL stored on it.

## Protocol Reference

This server implements the [keepassxc-browser protocol](https://github.com/keepassxreboot/keepassxc-browser/blob/develop/keepassxc-protocol.md).

## Development

```sh
phpunit --no-coverage --colors=never
php -d phar.readonly=0 bin/build-phar.php
php tests/phar-smoke.php
```

Architecture, association lifecycle, scale model, and vendored source commits are documented in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

Vendored canonical sources:

- Enchilada Framework `master` commit `4d6855cebbd508017a92a642722f34ecc8a9dd15`
- Enchilada Framework `feature/iniconfig` commit `8113edb43a8b54e7fc41e3c79300ee7e248ed233`
- Enchilada Extras `master` commit `a5da6bff1dd938f3962572e95c5710f4112f9881`
- Enchilada Tortilla `master` commit `eee6788fec0a8a427817ba23e933be8cd96fc7ea`
- Enchilada Comal `master` commit `ee40316890c08fc80ff57c2ff6d425b95e9400b3`

## License

BSD 2-Clause. See [LICENSE](LICENSE).
