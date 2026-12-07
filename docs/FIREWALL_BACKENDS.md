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

## The only implementation in this build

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

Only access policies compile. A NAT policy is refused with
`ErrorCode::Unsupported` and the message *"only access policies are compiled by
this backend yet"*; a structurally invalid policy is refused with its own error.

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
        counter log prefix "WULFWALL:wulfwall:default " drop
    }
    chain input_v6 {
        type filter hook input priority filter; policy accept;
        # IPv6 rules from policy "Edge access policy"
        # rule 2: Drop SSH from anywhere else
        counter log prefix "WULFWALL:wulfwall:2 " drop
        # rule 4: WireGuard transport
        counter ct state new log prefix "WULFWALL:wulfwall:4 new " accept
        # rule 6: Default deny
        counter ct state new log prefix "WULFWALL:wulfwall:6 new " drop
        # default action for unmatched traffic
        counter log prefix "WULFWALL:wulfwall:default " drop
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
| `# rule N: <name>` | Traceability: every emitted line can be mapped back to the policy rule. The comment sits on its own line so it cannot disable the rule |
| `counter` | Hit counts per rule, which the monitoring page is meant to read back |
| `log prefix "WULFWALL:wulfwall:<n> " (new )` | One greppable prefix per rule. `LogMode::Connections` adds `ct state new`; `Packets` and `Both` log every packet; `None` omits logging entirely |
| Address sets | Groups are flattened through `ObjectIndex`, so one rule carries the union of its members' addresses |
| `icmp type { echo-request }` / `icmpv6 type ...` | The ICMP family keyword follows the chain, not the policy |
| `meta l4proto gre` / `ip protocol 47` | Bare protocol objects: symbolic names go through `meta l4proto`, numeric ones through `ip protocol` |
| `iifname { "eth0" } ` | Emitted when `CompileContext::interfaces` is set, or when a rule carries interface/zone objects |

Two deliberate omissions:

- No `flush ruleset`, no `table inet filter`, no `destroy table` of anything but
  Wulfwall's own name.
- No `nat` chain, because no NAT compiler exists yet.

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

The same reasoning applies to a real backend's delete step: it must remove and
re-create `table inet ww_wulfwall`, never the filter table.

## What an iptables-nft emitter would require

Not implemented in this build. The design constraints, so the shape is not lost:

1. **Backend detection must distinguish generators.** `iptables` on a modern host
   is usually `iptables-nft` (the nftables backend), while `iptables-legacy`
   programs the old tables. Both may be installed and both may hold rules.
   `LocalDiscovery` already records which binaries exist and which produced
   output, and warns when both report rules.
2. **A dedicated chain per concern.** The equivalent of the scoped table is a set
   of chains with a reserved name prefix (for example `WW-INPUT`), jumped to from
   `INPUT` by a single managed jump rule.
3. **Idempotent restore.** Application would be
   `iptables-restore --noflush` of a file that first flushes only the managed
   chains (`-F WW-INPUT`, `-X`), never the built-in ones.
4. **Comment tagging.** `-m comment --comment "WULFWALL:wulfwall:<n>"` gives the
   same traceability as the nftables log prefix.
5. **Rule counters** (`-v`) for the hit column, read back during monitoring.
6. **A syntax check** that does not apply: `iptables-restore --test` where
   available.
7. **Persistence** through `netfilter-persistent`/`iptables-save`, which on an
   nftables host writes `/etc/nftables.conf` anyway — hence the temptation to
   translate rather than duplicate, and hence the decision to implement nftables
   first and treat iptables-nft as a compatibility surface.

The existing `CompiledRuleset::backend` field and `FirewallBackendKind` enum
already carry `IptablesNft` and `IptablesLegacy`, and `validation::codes::
BackendUnsupported` warns when a target runs UFW or firewalld, which Wulfwall
manages only after conversion to a native ruleset.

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
- `KNOWN_LIMITATIONS.md` — the honest list, including "no real backend".