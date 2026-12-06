# SSH transport

**Status: not implemented.** No code in this build opens a network connection, runs
`ssh`, or authenticates to a remote host. This document records the design so that
the implementation has a fixed contract to meet, and so that the documents that
depend on it (`THREAT_MODEL.md`, `ROADMAP.md`, `DEPLOYMENT_SAFETY.md`) can be
read without guessing.

## What exists instead

| Component | What it does | Limit |
| --- | --- | --- |
| `transport::ProcessRunner` | Runs a **local** program with an argument vector, no shell, an enforced timeout and capped output | Local only; no SSH awareness |
| `domain::Node` | Stores `address`, `sshPort`, `sshUser`, `sshAlias`, `proxyJump`, `authMethod`, `identityFile`, `hostKeyFingerprint` and validates them | Data only; nothing consumes it |
| `ErrorCode` | Provides `TransportFailure`, `AuthenticationFailure`, `HostKeyFailure`; `HostKeyFailure` is classified critical by `isCritical()` | No producer yet |
| `ConnectionState` | `unknown`/`reachable`/`degraded`/`unreachable`, shown per node | Only set to `reachable` after a *local* discovery run |
| `AuthMethod` | `agent`, `keyfile`, `password`, `keyboard_interactive` | Stored and validated, never used to authenticate |

The frontends state the gap explicitly rather than failing obscurely:

- `wulfwall discover --node <remote>` returns `Unsupported` with
  *"remote discovery requires the SSH transport, which is not enabled yet; only the
  local system can be discovered in this build"* and a non-zero exit code.
- The GUI reports *"Remote deployment requires the SSH transport, which is not part
  of this build"* and *"Remote discovery not enabled"*.
- `docs/KNOWN_LIMITATIONS.md` lists it in one line.

## Intended design

### Process model: OpenSSH as a child process

The transport will invoke the system `ssh` binary through a new
`transport::SshTransport` class shaped like `ProcessRunner`: an argument vector,
no shell, an enforced timeout, capped output, and a `Status`/`Result` return. No
SSH library is planned: OpenSSH already implements the protocol, honours
`~/.ssh/config`, and its behaviour is what operators audit.

```text
ssh -T -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o UserKnownHostsFile=<private>/known_hosts \
    -o ConnectTimeout=10 -o ServerAliveInterval=5 -o ServerAliveCountMax=3 \
    -p <port> -l <user> <target> -- <remote command>
```

Rules for the argument vector:

- Every option and value is a **separate argument**; nothing is concatenated into a
  shell string. This is the same discipline `ProcessRunner` already enforces.
- `<target>` is `node.sshAlias` when set (so `~/.ssh/config` supplies HostName,
  User, Port and ProxyJump), otherwise `node.address`.
- `<remote command>` must come from a **fixed allow-list** of command lines. No
  discovered or operator-supplied text is ever interpolated into the remote command
  string, because OpenSSH joins its arguments and hands them to the remote shell.
  Where a value is unavoidable (for example a container id), it is validated against
  a strict character class first and quoted for the remote shell explicitly.
- `-o ProxyJump=<value>` is added when `node.proxyJump` is set and no alias is used.
- `-o IdentitiesOnly=yes` accompanies `-i <identityFile>` so an agent cannot offer
  unrelated keys.
- `-tt` is added only for the interactive/MFA path described below.

### Host key verification policy

| Step | Behaviour |
| --- | --- |
| First connection to a node | The presented key is **not** trusted automatically. The operator must accept the fingerprint, which is then stored in `nodes.host_key_fingerprint` |
| Every later connection | The key presented by the host must match the stored fingerprint; a mismatch aborts with `ErrorCode::HostKeyFailure` (critical) and nothing is executed |
| Unknown host, strict mode | `StrictHostKeyChecking=yes` against a Wulfwall-owned `known_hosts` in a private directory (`core::Paths`, `0700`/`0600`). `StrictHostKeyChecking=no` is forbidden |
| Changed host key | Treated as an active attack or a rebuilt host: the message says which, and the operator must clear the pin explicitly |

The fingerprint column and the `HostKeyFailure` code already exist, so the pinning
data model is in place.

### Authentication

Preference order, matching `AuthMethod`:

1. **SSH agent** (`agent`) — default; nothing is stored or read by Wulfwall.
2. **Private key file** (`keyfile`) — `identityFile` holds a *path*; the key itself
   is never copied into the database, log or error message.
3. **Keyboard-interactive / MFA** (`keyboard_interactive`) — requires a PTY
   (`-tt`) and an interactive prompt in a terminal or dialog that is destroyed
   afterwards. The response is never written to disk.
4. **Password** (`password`) — last resort, same interactive handling. No
   `sshpass`, no password in `argv`, no environment variable.

Batch calls always pass `BatchMode=yes` so a missing credential fails fast instead
of waiting for input that will never arrive.

### Timeouts, cancellation and output bounds

| Concern | Design |
| --- | --- |
| Connection timeout | `ConnectTimeout` option, default 10 s |
| Idle connection | `ServerAliveInterval=5`, `ServerAliveCountMax=3` |
| Whole call | The same bounded wait `ProcessRunner` uses, with `kill()` on expiry |
| Cancellation | A cooperative flag checked between calls, plus process termination for the in-flight one; discovery is already cancellable |
| Output | The same per-stream byte cap and `truncated` flag as `ProcessRunner` |
| Exit codes | `0` success; `255` is SSH's own failure and must be classified from stderr into transport, authentication or host-key failure; any other non-zero is the remote command's |

Repeated calls to the same node should share one connection through
`ControlMaster`/`ControlPersist` with the socket in a private directory, so a
discovery run does not pay the handshake cost per command.

### Consumers

| Feature | Would use |
| --- | --- |
| Remote discovery | `LocalDiscovery`'s command list, executed remotely, parsed by the same `DiscoveryParsers` |
| Real nftables backend | `probe` (`nft -j list ruleset`), `syntaxCheck` (`nft --check -f -`), `apply`, `verify`, `persist`, `armRollback`/`rollback` |
| Node status | A bounded probe to set `ConnectionState` |
| Audit | Every session's outcome, without credentials |

## Testing plan

An `SshTransport` can be tested without a server: place a fake `ssh` executable on
`PATH` that records its `argv` and emits canned output, then assert that

- no option is ever concatenated into a shell string,
- `StrictHostKeyChecking=no` never appears,
- a host-key mismatch produces `HostKeyFailure` and no follow-on command,
- a timeout produces `Timeout`/`TransportFailure` and a killed process,
- oversized output is truncated rather than buffered.

This is the same technique `ProcessRunner::findExecutable()` already allows.

## What must not be built

- `StrictHostKeyChecking=no`, `UserKnownHostsFile=/dev/null`, or any flag that
  disables verification.
- Password or passphrase values passed on the command line, in the environment, or
  written to the database.
- Shell string composition of remote commands, including `sh -c` wrappers around
  interpolated data.
- Automatic retry after a host-key failure.
- A background daemon or an inbound listener.

## Related reading

- `THREAT_MODEL.md` — threats 21 and 22, both open until this exists.
- `ROADMAP.md` — this is the first item of the next phase.
- `FIREWALL_BACKENDS.md` — the backend contract the remote transport must feed.
- `ROLLBACK.md` — why a remote deployment needs a rollback mechanism that does not
  depend on the session that made the change.
