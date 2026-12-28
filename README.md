# zeta_vault

**zeta_vault** is the local-first secret and identity service for ZetaX.

## Architecture

    zeta_agent / zeta_trader / third-party programs

     zeta_vault_ctl / stable C ABI client library

           zpp/wire over Unix socket

              zeta_vault_server

     Argon2id + XChaCha20-Poly1305 file vault

The stable SDK boundary is C. C++ users include `<zeta_vault/zeta_vault.hpp>`, a header-only RAII wrapper implemented entirely in terms of the C ABI. There is no separate C++ ABI library.

## Installed commands and separate test data

Source `~/git/zsa/env.sh` after installation. Check `command -v zeta_vault_server` and `command -v zeta_vault_ctl` for the selected Release binaries. Pin the absolute Release executable in service definitions. Verify client SHA-512 registrations after rebuilding authorized clients.

Both profiles default to `~/.local/share/zeta/vault.bin` and `$XDG_RUNTIME_DIR/zeta/vault.sock` (fallback `/tmp/zeta-vault-<uid>/vault.sock`). Selecting Debug alone can open the live vault. Use private directories (mode 0700), test secrets and a separate password entered interactively. This example requires `XDG_RUNTIME_DIR` and grants no password exemptions. If needed, pass a separate test-only `--permission` file.

``` bash
root="${ZETA_INSTALL_ROOT:-$HOME/.local/zetax}"
"$root/Debug/bin/zeta_vault_server" \
  --vault "$HOME/.local/share/zeta-debug/vault.bin" \
  --socket "${XDG_RUNTIME_DIR:?}/zeta-debug/vault.sock"
```

In a second terminal select the same root and test socket explicitly. Omitting the socket can connect to the live service.

``` bash
"${ZETA_INSTALL_ROOT:-$HOME/.local/zetax}/Debug/bin/zeta_vault_ctl" \
  --socket "${XDG_RUNTIME_DIR:?}/zeta-debug/vault.sock" list
```

## Registering applications

    zeta_vault_server [--vault PATH] [--socket PATH] [--permission PATH]

**Upgrade:** Without a permission file, or with `[]`, only `ping` is password-free. Before upgrading an unattended client, register the SHA-512 of its actual executable. Replace each enabled placeholder below with the 128 hex digits from `sha512sum`. Multiple versions or programs in one entry share permissions.

``` bash
sha512sum /path/to/zeta_trader_hpx /path/to/zeta_trader_md
zeta_vault_server --vault ~/private/vault.bin --permission ~/private/permission.json
```

``` json
[
  {
    "name": "zeta_trader",
    "enabled": true,
    "executables": [
      {"enabled": true, "sha512": "<sha512sum-zeta_trader_hpx>"},
      {"enabled": false, "sha512": "<sha512sum-zeta_trader_md>"}
    ],
    "permissions": {
      "get": ["ctp_*", "*user"],
      "put": ["id_1", "id_2"],
      "remove": [],
      "list": ["ctp_*", "*github*"]
    }
  }
]
```

Use a strict JSON array without comments or trailing commas. Each entry needs a unique nonempty name, a nonempty executables array and a permissions object. Active digests are unique across all groups, ignoring case. Unknown or duplicate fields, invalid rules and file errors prevent startup. The server reads at most 1 MiB from a regular file owned by the effective user or root. The final path must not be a symlink. Group and other write access are forbidden. Use a private directory and mode 0600. Restart after editing the file or changing binaries.

Both groups and executables accept a boolean `enabled` that defaults to true. Set it to false on a group to suspend every executable in it, or on one executable to suspend only that entry. Disabled entries still require a string `sha512` but may keep placeholders or duplicate digests. Supply a valid unique digest before re-enabling. Disabling removes only that registration's password exemptions. With all entries disabled, the same rules apply as for `[]`.

Each permission is an independent array of password exemptions. Any matching rule suffices. An omitted field or `[]` grants none. For `get`, `put` and `list`, use exact IDs, `prefix*`, `*suffix`, `*part*` or `*`. Each star matches zero or more characters. Only one star per edge is allowed. Empty patterns, `**` and interior stars are invalid. The literal part must fit a valid ID (63 bytes maximum, up to 65 bytes including stars). The `remove` array accepts exact IDs only. Lock always requires the master password.

Before upgrading the server, replace `"list": true` with `"list": ["*"]` and `"list": false` with `"list": []`. Replace wildcard `remove` grants with explicit IDs or `[]`. Old rules prevent startup, including in disabled groups.

The server intersects the list query with the application's list rules. An out-of-scope query succeeds with no results. Supplying a password cannot expand partial grants. Without list rules, the server challenges once per request and applies just the query after authentication.

**Important for automation:** When `get` includes `"*"`, a missing valid ID outside the application's list rules returns success and 32 stable lowercase hex characters. This includes file output from `ctl get`. A successful read may therefore supply invalid credentials to a downstream service. Prefer exact IDs or prefix/suffix rules if the caller needs `NOT_FOUND`. Other authorized reads retain `NOT_FOUND`. Length, format or downstream validation can still reveal existence.

## API and management client

The C API supports these operations.

- connect and ping;
- put or replace an exportable secret;
- get an exportable secret into a libsodium-managed buffer;
- remove a secret;
- list visible secret identifiers in lexical order, optionally filtered;
- lock the server until it is restarted and interactively unlocked.

Existing SDK calls never prompt. A denied operation returns `ACCESS_DENIED`. Check `zeta_vault_client_password_required` for a valid challenge. The `_with_password` variants append a borrowed byte pointer and length (1–4096) to the existing arguments. C++ overloads take a final `std::string_view`. Exempt calls skip password verification, even on these variants. A proof grants one operation. Upgrade the client library and ctl for protected operations.

On a challenge, ctl closes the connection, prompts once on `/dev/tty` with echo disabled, then reconnects for a fresh challenge. Missing terminals, wrong passwords and transport errors fail the command. A failed transport never triggers automatic replay. Input time is outside the 10-second proof deadline.

When client creation fails, pass `NULL` to `zeta_vault_client_last_error` immediately on the same thread to retrieve the detailed creation diagnostic. The C++ wrapper includes this detail in its exception automatically.

Secret identifiers must match `^[a-z][a-z0-9_]{0,62}$`. The installed `zeta_vault_ctl` uses the same public C ABI through the header-only C++ wrapper:

```
zeta_vault_ctl [--socket PATH] [--timeout-ms MS] put <secret_id> <secret-path>
zeta_vault_ctl [--socket PATH] [--timeout-ms MS] put-utf8 <secret_id>
zeta_vault_ctl [--socket PATH] [--timeout-ms MS] get <secret_id> <secret-path>
zeta_vault_ctl [--socket PATH] [--timeout-ms MS] show-utf8 <secret_id>
zeta_vault_ctl [--socket PATH] [--timeout-ms MS] remove <secret_id>
zeta_vault_ctl [--socket PATH] [--timeout-ms MS] list [pattern]
```

Only `list` accepts a query pattern. Quote it to prevent shell expansion, for example `zeta_vault_ctl list '*github*'`. Omission selects all visible IDs. An empty match prints nothing and exits successfully. All read, write and delete commands and APIs require one exact ID even under wildcard grants.

Use `zeta_vault_client_list_secrets_matching` or `zeta_vault_client_list_secrets_matching_with_password` in C and release the result with `zeta_vault_secret_id_list_free`. C++ exposes `list_matching(pattern)` and `list_matching(pattern, password)`. Existing `list()` and `list(password)` send an empty request. Upgrade the server before using filters. A rejected filter is never retried as an unfiltered query.

`put` reads raw bytes from a non-symlink regular file owned by the current UID with no group or other permissions. `get` atomically creates a new mode-0600 file and refuses to replace an existing path. These input and output files contain the **plaintext secret**: keep them private and remove them as soon as the transfer is complete.

`put-utf8` reads one non-empty UTF-8 line directly from `/dev/tty` with echo disabled. The terminating Enter is not stored; spaces and Unicode characters are preserved without trimming or normalization. The secret is never accepted through command-line arguments, standard input, or environment variables. Use the file-based `put` command for multiline or binary values. The CLI validates the hidden input before connecting, so `--timeout-ms` applies only to socket communication and does not limit the time available for typing.

`show-utf8` reveals a stored secret directly on the terminal for manual inspection. It refuses non-terminal standard output, rejects empty, binary, multi-line, invalid UTF-8, and terminal-control values, and appends one newline after the displayed value. This command intentionally exposes plaintext to the terminal scrollback and any terminal capture tool; keep the file-based `get` command as the safer default for automation.

## Security model

- The server reads the master password interactively from `/dev/tty` with echo disabled. Passwords are not accepted through command-line arguments or environment variables.
- The CLI reads `put-utf8` values from `/dev/tty` with echo disabled, keeping them out of process arguments, shell history, and environment variables.
- The CLI shows `show-utf8` values only on a terminal and rejects terminal control characters, but the revealed plaintext can remain in scrollback.
- The password derives the data-encryption key with libsodium Argon2id.
- Vault contents are encrypted with XChaCha20-Poly1305 and written atomically to a mode-0600 file.
- The vault file has a process-level exclusive lock, preventing concurrent servers from overwriting the same file.
- The Unix socket and its parent directory are private. Linux clients and the server verify each other's effective UID with `SO_PEERCRED`.
- The server hashes the connected peer's main executable for exemptions. A failed lookup grants none. Protect the plaintext permission file against edits. The startup password does not authenticate the file.
- In-memory secret values use libsodium secure allocation. Temporary plaintext protocol and persistence buffers are explicitly erased.

The current release protects secrets at rest and reduces accidental exposure through process arguments, environment variables, configuration files, and cross-user access. It does **not** isolate mutually untrusted processes running under the same UID. Avoid granting broad exemptions to interpreters or ctl. Audit logging, rollback protection, key rotation, and non-exporting signing/provider operations remain future work. A client that calls `get_secret` necessarily receives plaintext in its own process memory.

## Build

Dependencies are supplied by ZetaX repositories:

- `zpp >= 2.0.0, < 3.0.0`;
- libsodium from `zeta_forge deps`;
- GTest when tests are enabled.

The preferred entry point mirrors other ZetaX C++ projects:

``` bash
./zbuild.py build --profile debug
./zbuild.py install --profile debug
```

Direct CMake configuration is also supported when the installed `zpp` and `zeta_deps` packages share the selected profile prefix:

``` bash
cmake -S . -B build -G Ninja \
  -DCMAKE_BUILD_TYPE=Debug \
  -DCMAKE_INSTALL_PREFIX="${ZETA_INSTALL_ROOT:-$HOME/.local/zetax}/Debug"
cmake --build build
ctest --test-dir build --output-on-failure
```

On Linux, run the installed client from `<root>/Debug/bin/zeta_vault_ctl` or `<root>/Release/bin/zeta_vault_ctl`. Its ELF RPATH searches `$ORIGIN/../lib` before an inherited `LD_LIBRARY_PATH`. Install the matching C library with the tool. Forge leaves the original flat installation and the shell PATH alone.

## Run

Use `zeta_vault_server -h` or `zeta_vault_server --help` to list options without starting the server or entering a password.

``` bash
./build/Release/src/zeta_vault_server
```

The default vault path is `$HOME/.local/share/zeta/vault.bin`. The default socket is `$XDG_RUNTIME_DIR/zeta/vault.sock`, or `/tmp/zeta-vault-<uid>/vault.sock` when `XDG_RUNTIME_DIR` is unavailable.

## Storage scope and compatibility

v1.2.0 uses the same storage-v1 encrypted single-file backend. Vaults written by v0.2 load directly only when every identifier follows the v0.3 identifier rule. Use a v0.2 client to migrate legacy or overlong identifiers before upgrading; startup rejects such a vault without printing the offending ID. The internal storage boundary is replaceable. An SQLite backend should be added only after SQLite is managed centrally by `zeta_forge`; this repository must not establish an independent third-party dependency path.

# Current build contract

See [Unified build entry, defaults and verification scope](BUILD.org).
