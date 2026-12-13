# Firewall backends

A backend is the only component allowed to change a firewall. Everything else —
the object model, the validation engine, the compiler, the deployment engine —
works on data. This document describes the interface, what the nftables compiler
produces, who owns which rules, and what a real backend would have to do.

## The backend interface

`src/deployment/FirewallBackend.h`:

```cpp
struct BackendState {
    bool available{false};
    domain::FirewallBackendKind kind{domain::FirewallBackendKind::Unknown};
    QString runningConfig;      // current configuration, as text
    bool wulfwallPresent{false};
    QStringList notes;          // human-readable caveats
};

class FirewallBackend {
    virtual QString key() const = 0;                 // stable id, e.g. "mock-nftables"
    virtual QString displayName() const = 0;
    virtual bool isSimulated() const = 0;

    virtual Result<BackendState> probe() = 0;                    // read current state
    virtual Status syntaxCheck(const CompiledRuleset &) = 0;     // native validation
    virtual Status armRollback(const BackendState &, int seconds) = 0;
    virtual Status disarmRollback() = 0;
    virtual Status apply(const CompiledRuleset &) = 0;
    virtual Status verify(const CompiledRuleset &) = 0;
    virtual Status rollback() = 0;
    virtual Status persist(const CompiledRuleset &) = 0;         // survive reboot
};
```

The shape encodes the safety order the deployment engine relies on: probe before
compiling, validate syntax before arming, arm before applying, verify after
applying, persist only after verification, disarm last.

## NAT compilation

A NAT policy is a separate document of kind `nat`, assigned to the same node as the
access policy. `compiler/NatCompiler` turns it into its own tables, one per address
family, and `compiler/CompiledArtifact` concatenates them with the access tables into
one file, so a single staged deployment covers both:

```nft
table ip ww_nat {
    chain prerouting {
        type nat hook prerouting priority dstnat; policy accept;
        # nat rule 1: Publish HTTPS to the proxy
        tcp dport { 443 } dnat to 198.51.100.10
    }
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        # nat rule 2: Masquerade VPN clients
        ip saddr { 10.90.0.0/24 } masquerade
        # nat rule 3: Source-NAT internal egress
        ip saddr { 10.20.30.0/24 } snat to 203.0.113.10
    }
}
```

| Kind | Chain | Statements | Notes |
| --- | --- | --- | --- |
| Destination NAT | `prerouting` (`dstnat`) | `dnat to <host>[:port]` | One rule per target; a subnet target is a validation error because nftables cannot translate to a block |
| Source NAT | `postrouting` (`srcnat`) | `snat to <addr>[:port]` | Port translation optional |
| Masquerade | `postrouting` (`srcnat`) | `masquerade` | Takes no target; port translation is rejected as meaningless |
| IPv6 | `table ip6 ww_nat6` | same shapes | A NAT table serves one family, so each family gets its own |

The interface column matches `iifname` for destination NAT (ingress) and `oifname`
for source NAT and masquerade (egress). Only **Interface objects** produce a match:
a SecurityZone in that column cannot be resolved to interfaces yet, so the compiler
ignores it and validation warns about it rather than emitting a rule that silently
matches nothing.

## Simulated backend

`MockNftablesBackend` (`key() == "mock-nftables"`, `isSimulated() == true`,
display name *"Simulated nftables (host firewall untouched)"*). It keeps a JSON
"firewall" under the node's artefact directory:

| File | Purpose |
| --- | --- |
| `simulated-firewall.json` | `present`, `config`, `applied_at`, `rolled_back_at` |
| `candidate.nft`, `candidate-<timestamp>.nft` | The most recent candidate ruleset |
| `persisted.nft` | What `persist()` wrote; stands in for `/etc/nftables.conf` |
| `rollback.nft` | The previous configuration captured when rollback was armed |
| `rollback.armed` | Marker file: `armed_at=<ISO-8601>` and `timeout_seconds=<n>` |
| `deployment.lock` | `QLockFile` held for the duration of a deployment |

Behaviour worth knowing:

- `probe()` always reports `available = true` and adds the note
  *"simulated; no command was executed on this host"*.
- `syntaxCheck()` is a structural stand-in for `nft --check`: it fails an empty
  ruleset, a ruleset without a `table` declaration, unbalanced braces, or any
  occurrence of `flush ruleset`.
- `apply()` refuses with `Locked` unless `rollback.armed` exists, then records
  the candidate as the running configuration.
- `verify()` fails when nothing is present after apply, or when the running
  configuration text differs from the candidate.
- `rollback()` restores `rollback.nft` and removes the marker.
- `failNextApply(reason)` / `failNextVerify(reason)` let the tests inject a
  failure at a chosen stage.

It is the default everywhere: `wulfwall deploy`, the Deploy dialog and every test
use it unless another backend is named explicitly, so no development action can
change a real firewall by accident.

## Live nftables backend

`NftablesBackend` (`key() == "nftables"`, `isSimulated() == false`, display name
*"nftables (live kernel)"*, `src/deployment/NftablesBackend.cpp`) drives `nft`
through `transport::ProcessRunner` with argv vectors only — no shell, no
interpolation of runtime values into a command, an 8 s timeout and an 8 MiB
output cap per call. Every invocation is recorded in `journal()`, so a test or an
audit line can prove exactly what ran.

### Scope

The backend owns three tables and nothing else:

| Table | Contents |
| --- | --- |
| `inet ww_wulfwall` | Access rules, one chain per address family |
| `ip ww_nat` | IPv4 destination NAT, source NAT and masquerade |
| `ip6 ww_nat6` | The same for IPv6 |

`ownedTables()` is the single source of truth for that list. `apply()` deletes
only those tables, and only the ones that exist — `nft -f` aborts a script at the
first error, so a blind `delete` of a missing table would break the whole
transaction. `flush`, `destroy table` of anything else and `table inet filter`
never appear in generated input. A foreign table stays byte-identical: the
integration test asserts that with `nft list table inet ww_foreign` before and
after both an apply and a rollback.

### Guard: the backend must be allowed to act

The backend never assumes it may touch a kernel. `ensureAllowed()` runs before
`probe`, `syntaxCheck`, `armRollback`, `apply`, `verify`, `rollback` and
`persist`, and it fails closed:

| Situation | Result |
| --- | --- |
| `requireIsolatedNetns = false` | Allowed. This is the explicit, auditable "act on this machine" opt-in (`--allow-host-namespace`, the Deploy dialog checkbox) |
| `/proc/1/ns/net` is readable and differs from `/proc/self/ns/net` | Allowed: proven to be an isolated namespace |
| `/proc/1/ns/net` is readable and identical | `PermissionDenied`: *this process is in the host network namespace* |
| `/proc/1/ns/net` is unreadable and nothing was declared | `PermissionDenied`: isolation cannot be proven, so the kernel might be the host's |
| A declared identity (`declaredNamespaceId`, `WULFWALL_NFT_NS_ID`) matches `/proc/self/ns/net` | Allowed: the caller's declaration is verified, not trusted |
| A declared identity does not match | `PermissionDenied`, treated as unprovable |

The unprivileged case is the important one. As a normal user — and always from
inside a user namespace — `/proc/1/ns/net` cannot be read at all, because reading
a namespace link of a process in a parent user namespace needs `CAP_SYS_PTRACE`
there. An earlier version of this guard compared the two links and treated
"cannot tell" as "isolated", which silently allowed every host write. The code
now treats "cannot tell" as a refusal: `tst_nftables_backend` asserts it, and the
live integration test supplies a real identity read inside the namespace it
created.

Because isolation cannot be inferred, nothing in this build lifts the guard
implicitly: the CLI needs `--allow-host-namespace`, the GUI needs a ticked
checkbox, and the deployment engine never sets the flag on its own.

### Lifecycle

| Step | Implementation |
| --- | --- |
| `probe()` | `nft list ruleset` plus `nft list table` per owned table; `runningConfig` holds only the Wulfwall-owned part, so the diff and the backup never contain somebody else's firewall |
| `syntaxCheck()` | Writes the candidate to a 0600 file and runs `nft -c -f`; a rejected candidate never reaches the kernel |
| `armRollback()` | Writes the previous configuration and a marker, then starts a **detached** `sh -c` watchdog, so the restore does not depend on this process surviving |
| `apply()` | Refuses unless the rollback is armed, re-validates, removes the owned tables that exist, then `nft -f` the candidate |
| `verify()` | Every table the candidate declares must exist, and every rule comment the compiler emitted must appear in `nft list ruleset` — the cheapest honest proof that the kernel holds the rules that were reviewed |
| `persist()` | Writes the ruleset to `Options::persistPath` (0600). With no path configured it fails with `Unsupported` instead of guessing, and the CLI refuses before the first stage runs |
| `rollback()` | Removes the owned tables that exist, restores the recorded configuration when there was one, then disarms |

### Using it

```bash
# Rehearse against the live kernel: read-only, the apply stage never runs.
wulfwall deploy --node lab-gw-01 --backend nftables --dry-run

# Deploy for real, after saying so explicitly.
wulfwall deploy --node lab-gw-01 --backend nftables \
    --allow-host-namespace --persist /etc/nftables.d/wulfwall.nft
```

`--allow-host-namespace` is the consent; `--persist` is where the ruleset is kept
for the next boot. Without the first the backend refuses. Without the second the
command refuses before touching anything, because a deployment that applies and
then fails at the persist stage would leave a changed machine and no record of
how to reproduce it.

In the GUI the choice is the *Backend* group of the Deploy dialog: a combo box
(simulated / live), a persist path, and a checkbox that must be ticked before
*Deploy* is enabled. *Rehearse (dry run)* stays available and read-only.

### Testing

| Test | What it proves |
| --- | --- |
| `tst_nftables_backend` (on the host) | Ownership scope, no `flush` anywhere in the removal script, missing work directory, unsafe rollback timeouts, apply without an armed rollback, and the fail-closed namespace guard — all of it with an empty `journal()`, i.e. no command ever ran |
| `tests/integration/nftables_namespace.sh` | The full lifecycle on a real kernel inside a throw-away user+network namespace made with `unshare -rn`: probe, arm, syntax check, apply, verify, rollback, persist, a foreign table surviving both apply and rollback, verification catching a rule the kernel does not hold, and `nft -c` rejecting a broken candidate. Exit code 77 means the platform has no unprivileged namespaces and ctest reports a skip |

The integration test is registered in ctest as `integration_nftables_namespace`.
It creates `wwtest-a`, `wwtest-b` and `wwbr0` inside its own namespace only. The
host firewall is never read or written by either test.
## What the compiler produces

`NftablesCompiler::compile()` returns a `CompiledRuleset`:

| Field | Meaning |
| --- | --- |
| `backend` | `FirewallBackendKind::Nftables` |
| `content` | Complete file, ready for `nft -f` |
| `fileName` | `wulfwall-wulfwall.nft` (from `tableSuffix`) |
| `emittedRuleIds`, `emittedRuleCount` | Which policy rules produced output |
| `warnings` | Non-fatal ignores, e.g. an object that could not be expanded |
| `scopedOnly` | `true`: the ruleset only adds Wulfwall's own tables |

An access policy compiles on its own; `compileArtifact()` adds the NAT document
assigned to the same node and returns the single file a deployment applies. A
structurally invalid policy is refused with its own error.

### Real output

This is the actual output for the seeded `Edge access policy`, produced by
`wulfwall policy diff` (abridged to the parts that matter):

```nft
# Wulfwall — generated nftables ruleset
#
# Node ............. edge-gw-01
# Policy ........... Edge access policy
# Revision ......... 0
# Generated ........ 2026-12-06T22:19:00Z
#
# This file only creates the tables Wulfwall owns. It never flushes the
# global ruleset, so Docker, systemd-networkd and third-party rules keep
# working. Applying it twice is safe.
table inet ww_wulfwall {
    chain input_v4 {
        type filter hook input priority filter; policy accept;
        # established traffic for sessions this host opened
        ct state established,related counter accept comment "WULFWALL:wulfwall:established"
        # IPv4 rules from policy "Edge access policy"
        # rule 1: Allow SSH from trusted sources
        ip saddr { 192.0.2.0/24, 203.0.113.7, 10.90.0.0/24 } tcp dport { 22 } \
            counter ct state new log prefix "WULFWALL:wulfwall:1 new " accept
        # rule 2: Drop SSH from anywhere else
        tcp dport { 22 } counter log prefix "WULFWALL:wulfwall:2 " drop
        # rule 3: Public web traffic to the proxy
        ip daddr { 198.51.100.0/24 } tcp dport { 443, 80 } \
            counter ct state new log prefix "WULFWALL:wulfwall:3 new " accept
        # rule 4: WireGuard transport
        udp dport { 51820 } counter ct state new log prefix "WULFWALL:wulfwall:4 new " accept
        # rule 5: Allow diagnostics from the office
        ip saddr { 192.0.2.0/24 } icmp type { echo-request } counter accept
        # rule 6: Default deny
        counter ct state new log prefix "WULFWALL:wulfwall:6 new " drop
        # default action for unmatched traffic
        counter limit rate 5/second burst 10 packets \
            log prefix "WULFWALL:wulfwall:default " drop
    }
    chain input_v6 {
        type filter hook input priority filter; policy accept;
        # established traffic for sessions this host opened
        ct state established,related counter accept comment "WULFWALL:wulfwall:established"
        # IPv6 rules from policy "Edge access policy"
        # rule 2: Drop SSH from anywhere else
        counter log prefix "WULFWALL:wulfwall:2 " drop
        # rule 4: WireGuard transport
        counter ct state new log prefix "WULFWALL:wulfwall:4 new " accept
        # rule 6: Default deny
        counter ct state new log prefix "WULFWALL:wulfwall:6 new " drop
        # default action for unmatched traffic
        counter limit rate 5/second burst 10 packets \
            log prefix "WULFWALL:wulfwall:default " drop
    }
}
```

(In the real file each rule is one line; the two `\` continuations above are for
page width only.)

Reading the output:

| Construct | Why it is there |
| --- | --- |
| `table inet ww_wulfwall` | One table, one owner. The `ww_` prefix and the `wulfwall` suffix come from `CompileContext::tableSuffix` |
| `chain input_v4` / `input_v6` | Separate chains because an nftables set has a single address family. A rule that can only match IPv4 gets no IPv6 counterpart, and vice versa |
| `policy accept` plus an explicit default rule | The default verdict is visible in the file and counted, rather than hidden in chain policy. `CompileContext::defaultAction` defaults to deny, so the last rule drops |
| `ct state established,related … accept` | Replies to connections this host opened arrive on the input hook and match no policy rule. Without this line a deny default stops name resolution, package updates and live SSH sessions the moment the ruleset lands, so it is the first rule of every chain and carries its own marker |
| `iifname "lo" … accept` | The host talking to itself is never filtered: every `127.0.0.1:port` service on the box goes through the input hook, and a deny default would cut it |
| `--default-action allow` | The implicit verdict is a compile option, not a hidden constant. Deny is the default; Allow exists for a host that already has its own policy, because the implicit verdict reaches every interface while the existing policy may have been scoped to one |
| `limit rate 5/second burst 10 packets` on the default rule | A default deny on a host that faces the internet logs every stray packet; unthrottled that fills the journal in minutes |
| `# rule N: <name>` | Traceability: every emitted line can be mapped back to the policy rule. The comment sits on its own line so it cannot disable the rule |
| `counter` | Hit counts per rule, which the monitoring page is meant to read back |
| `log prefix "WULFWALL:wulfwall:<n> " (new )` | One greppable prefix per rule. `LogMode::Connections` adds `ct state new`; `Packets` and `Both` log every packet; `None` omits logging entirely |
| Address sets | Groups are flattened through `ObjectIndex`, so one rule carries the union of its members' addresses |
| `icmp type { echo-request }` / `icmpv6 type ...` | The ICMP family keyword follows the chain, not the policy |
| `meta l4proto gre` / `ip protocol 47` | Bare protocol objects: symbolic names go through `meta l4proto`, numeric ones through `ip protocol` |
| `iifname { "eth0" } ` | Emitted when `CompileContext::interfaces` is set, or when a rule carries interface/zone objects |

Two deliberate omissions:

- No `flush ruleset`, no `table inet filter`, no `destroy table` of anything but
  Wulfwall's own names.
- No `nat` chain in the access table: translation lives in its own tables
  (`ip ww_nat`, `ip6 ww_nat6`), see the NAT compilation section above.

## The ownership model

`domain::RuleOwnership` names five owners — `wulfwall`, `docker`, `system`,
`third_party`, `unmanaged` — and Wulfwall claims only the first.

| Mechanism | Effect |
| --- | --- |
| One table name, derived from `tableSuffix` | Wulfwall cannot collide with `filter`, `DOCKER*`, `ufw*` or distribution tables |
| `scopedOnly` flag on the compiled artefact | States the invariant in data, not in a comment |
| `syntaxCheck()` rejects `flush ruleset` | The mock backend enforces the invariant even if the compiler were changed |
| Discovery ownership notes | `Docker-managed tables or chains detected; Wulfwall will not modify them` |
| Validation warnings | `backend.unsupported` when the target uses UFW or firewalld |

**Why no global flush.** A global flush would delete Docker's `DOCKER` chains,
systemd-networkd rules, fail2ban chains and any hand-written rule on the host.
The consequences are not cosmetic: flushing Docker's chains breaks container
port publishing until the daemon restarts, and flushing a management allow can
end the session that performed the flush. Wulfwall therefore manages a namespace
it fully controls, and leaves everything else untouched — including everything it
cannot attribute.

The same reasoning applies to the live backend's delete step: it removes and
re-creates `inet ww_wulfwall`, `ip ww_nat` and `ip6 ww_nat6`, and only those —
after checking that each exists, because `nft -f` aborts at the first error and a
half-executed deletion is worse than none.

## The iptables-nft emitter

`compiler/IptablesCompiler` compiles an access policy to `iptables-restore` input.
It is the same design as the nftables emitter — a scoped, reviewable artefact that never
flushes somebody else's firewall — expressed in what iptables can actually say:

| Property | How it is honoured |
| --- | --- |
| Ownership | Wulfwall owns the chain `WW-INPUT` and one jump rule from `INPUT` into it. The artefact declares and empties that chain and nothing else: `-F INPUT`, `-P INPUT` and `-X` never appear, and the structural check refuses them |
| Idempotence | The first thing in the table section is `-F WW-INPUT`, so applying the artefact twice cannot duplicate rules |
| The jump | Emitted by `jumpRule()` separately, because iptables cannot express "add if absent" inside a restore file: the backend checks with `iptables -C INPUT -j WW-INPUT` and inserts only when it is missing |
| Logging | iptables allows one target per rule, so a logged rule becomes two rules with the same match: `-j LOG --log-prefix ...` then the verdict. The prefix is kept inside the kernel's 29-character limit |
| Address lists | One rule per source/destination pair, capped at 512 expanded rules per policy — hitting the cap is a warning the operator can read, not a silent truncation |
| IPv6 | iptables is IPv4-only. A rule whose match is IPv6-only is **skipped and counted**, never widened to IPv4, and the artefact carries a warning pointing at the nftables backend for dual-stack hosts |

Review it with:

```bash
wulfwall policy compile --emit iptables-nft
```

and the integration test proves the output is valid input for a real iptables-nft: the
artefact is piped into `iptables-restore --test` inside the Ubuntu lab container.

Still missing for a complete iptables path: a backend that applies it
(`iptables-restore --noflush`), verifies it (`iptables-save`) and rolls it back.
Until then the emitter is a reviewable artefact, not a deployment target, and the
deployment engine keeps using the nftables backend.

## Capability and backend detection

`LocalDiscovery::collectFirewall()` runs read-only tools and then classifies:

| Order | Condition | Resulting `backend` |
| --- | --- | --- |
| 1 | `nft` exists and `nft -j list ruleset` produced output | `Nftables` |
| 2 | `iptables-legacy` exists and `iptables-legacy-save` produced output | `IptablesLegacy` |
| 3 | `iptables` exists and `iptables-save` produced output | `IptablesNft` |
| 4 | `ufw` exists | `Ufw` |
| 5 | `firewall-cmd` exists | `Firewalld` |
| — | none of the above | `Unknown` |

`nft -j list ruleset` output is also summarised for `tables`, `chains` and
`sets`, and checked for Wulfwall's own tables (`ww_` prefix or a name containing
`wulfwall`) and for Docker chains.

Mixed environments are **reported, not normalised**:

```text
warning: both nftables and iptables report rules: this host may use a mixed
         backend, so ownership must be reviewed before deployment
```

and, for a Docker host:

```text
Docker-managed tables or chains detected; Wulfwall will not modify them
```

Notes recorded during discovery are shown on the node page, stored in
`nodes.capabilities.notes` and in the discovery snapshot's `warnings`, and the
`backend.unsupported` validation finding fires when a policy targets a UFW or
firewalld node.

## Related reading

- `DEPLOYMENT_SAFETY.md` — how a compiled ruleset reaches a backend.
- `ROLLBACK.md` — what `arm`/`rollback` must guarantee in a real backend.
- `DOCKER_INTEGRATION.md` — why Docker's own rules are out of scope.
- `KNOWN_LIMITATIONS.md` — the honest list, including "no SSH transport, so the
  live backend can only act on this machine".