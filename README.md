# Agtech Controller Demo

A small, defensive C controller for a simulated irrigation system. It has
role-based logins, persistent login throttling, salted PBKDF2 password
hashing, a strict command whitelist and an append-only audit log.

The project is intentionally dependency-light: on macOS it uses the system
CommonCrypto framework, and on Linux it uses OpenSSL for PBKDF2-HMAC-SHA256
and random bytes.

## Features

- **First-run bootstrap**: with no credential file, the program asks for an
  administrator username and password.
- **Salted password hashing**: every account gets a fresh 16-byte salt from
  the OS CSPRNG and a PBKDF2-HMAC-SHA256 hash (100,000 iterations).
- **Constant-time comparison**: hashes are compared without early exit.
- **Unknown-user timing parity**: unknown usernames still pay the same PBKDF2
  cost as real accounts.
- **Persistent lockout**: after 3 consecutive failures an account is locked
  for 30 seconds. The counters are written to disk, so restarting the program
  does **not** reset an attacker's budget. Unknown usernames are throttled too.
- **Atomic storage**: credential and lockout files are written to a temporary
  file, `fsync`ed and renamed, with mode `0600`.
- **Safe input handling**: bounded reads, explicit NUL termination, overlong
  input rejection and password echo disabled on a TTY.
- **Strict command parser**: only uppercase `A-Z`, digits and `_`; exact
  whitelist match; no shell execution.
- **Audit log**: logins, lockouts, command execution and account creation,
  with no passwords written to disk.

## Requirements

- A C11 compiler (clang or gcc).
- macOS: the Command Line Tools; CommonCrypto is part of the SDK.
- Linux: OpenSSL development headers, for example:

```sh
sudo apt install libssl-dev      # Debian/Ubuntu
sudo dnf install openssl-devel   # Fedora
```

## Build and run

```sh
make            # builds build/agtech
make run        # runs the controller from this directory
make test       # builds and runs the unit tests
make clean
```

Run the binary from the project root, because the default paths are relative:

```text
data/credentials        credential database
data/credentials.state  persisted lockout state
logs/controller.log     audit log
```

The `data/` and `logs/` directories are created automatically with owner-only
permissions. The credential, state and log files are always mode `0600`.

## First run

```text
No accounts exist.
Create administrator username: admin
Password:
Confirm password:
Administrator 'admin' created.
Username: admin
Password:
Logged in as admin (administrator).
admin@agtech>
```

Usernames are 1 to 32 characters and may contain ASCII letters, digits and
underscores; they are converted to lowercase. Password policy: 8 to 128
characters, with at least one uppercase letter, one lowercase letter and one
digit.

## Commands

| Command | Role | Purpose |
| --- | --- | --- |
| `IRRIGATION_ON` | operator, admin | Turn simulated irrigation on |
| `IRRIGATION_OFF` | operator, admin | Turn simulated irrigation off |
| `GET_STATUS` | operator, admin | Show whether irrigation is on |
| `USER_ADD` | admin | Create an operator or admin account |
| `HELP` | operator, admin | List commands available to the current role |
| `LOGOUT` | operator, admin | End the session |
| `EXIT` | operator, admin | Quit the program |

Commands are case-sensitive. `USER_ADD` then prompts for the new username,
password, confirmation and role (`operator` or `admin`, default `operator`).

## File formats

Credentials (`data/credentials`):

```text
# agtech credentials v1
username:role:iterations:salthex:hashhex
alice:admin:100000:001122...:<64 hex characters>
```

Lockout state (`data/credentials.state`):

```text
# agtech lockout state v1
*unknown* 2 1730000123
alice 3 1730000123
```

`*unknown*` is the shared throttle bucket for names that do not match an
account. `locked_until` is a Unix timestamp. The state file never contains
password material.

## How input safety is guaranteed

C cannot validate an arbitrary pointer, so `main.c` guarantees the invariant
at the input boundary:

1. All input goes through `fgets()` into a buffer with a known size.
2. A failed `fgets()` is checked before any string function runs.
3. `fgets()` NUL-terminates every non-NULL return, so `strlen()` is safe.
4. If the line did not fit, the rest is drained and the line is rejected
   rather than silently truncated.
5. Only then is the string passed to `strlen()`/`commands_parse()`.

The parser still length-checks and character-checks the command, but the
termination guarantee comes from `main.c`, as it must in C.

## Security notes and limitations

- This is a local CLI demo, not a network service. There is no transport
  security or remote protocol.
- **Lockout persistence is only as strong as the data directory.** An attacker
  who can write `data/credentials.state` can reset counters; an attacker who
  can write `data/credentials` can replace hashes entirely. Protect the
  directory and run the controller with a dedicated user.
- Wall-clock time is used for `locked_until`. Moving the system clock backwards
  can extend a lock or, if moved far enough backwards, interfere with expiry.
  A production system should cap lock durations and use monotonic time for
  in-process decisions.
- Account lockout is also a denial-of-service lever: anyone who can reach the
  login prompt can lock an account for 30 seconds. The short window limits the
  impact; production systems usually add exponential backoff and an
  out-of-band unlock path.
- The throttle state assumes a single controller process. Multiple concurrent
  processes would race when rewriting the state file.
- Password echo is disabled on a TTY, but a signal such as `SIGINT` during the
  prompt can terminate the process before the terminal settings are restored.
  In a production shell application, restore terminal state from a signal
  handler or use a line editor library.
- Passwords are wiped from buffers with a volatile byte loop, which is not
  optimized away. Some copies may still exist in libc or terminal internals
  outside the program's control.
- PBKDF2 with 100,000 iterations is a demo work factor. Tune it upward for the
  hardware and response-time budget of a real deployment.
- There is no password-change, account-delete or unlock command yet; those are
  natural next additions.

## Source layout

| File | Purpose |
| --- | --- |
| `main.c` | Startup, first-run bootstrap, input loop, command dispatch |
| `auth.c` / `auth.h` | Credential storage, PBKDF2, salts, persistent lockout |
| `commands.c` / `commands.h` | Command whitelist, parser and role checks |
| `logger.c` / `logger.h` | Append-only audit log |
| `tests/` | Unit tests for auth, commands and logger |
| `Makefile` | Build, test and clean targets |
