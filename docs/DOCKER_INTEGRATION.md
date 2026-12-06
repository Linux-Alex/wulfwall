# Docker integration

Wulfwall treats Docker as infrastructure it *observes* and *models*, never as
something it starts, stops or reconfigures. This document describes what is
discovered, how container traffic relates to host firewall rules, and why the
application warns instead of pretending it can control published ports.

## What is discovered

`LocalDiscovery::collectDocker()` runs only if `docker` is on `PATH`.

| Call | Arguments | Data taken |
| --- | --- | --- |
| `docker ps` | `-a --no-trunc --format json` | Id, Names, Image, State, Ports, Labels per container (one JSON object per line) |
| `docker inspect` | `--format {{json .NetworkSettings.Networks}} <id>` | IPv4 address and prefix per network, global IPv6 address (only when present) |

Limits and failure behaviour:

- At most **64** `docker inspect` calls per run, so a host with hundreds of
  containers cannot stall discovery. Remaining containers keep their `ps`-derived
  data but have no address list.
- A malformed line in `docker ps` output is skipped; the rest of the list is kept.
- If Docker is installed but not reachable (permissions, daemon down), discovery
  records a warning such as
  `docker container list failed: <first 200 characters of stderr>` and continues
  with the remaining subsystems.
- Nothing is started, stopped, paused or written, and no container is inspected for
  secrets.

### Where the results go

| Destination | Content |
| --- | --- |
| `discovery_runs.payload` | The complete snapshot, including containers, as JSON |
| `discovered_containers` | `container_id`, `name`, `image`, `state`, `published_ports` (JSON), `addresses` (JSON), `labels` (JSON object), `compose_project` |
| `nodes.capabilities.docker` | True when at least one container was discovered |
| GUI "Docker" page | Container, image, addresses, published ports |

`compose_project` is filled from the `com.docker.compose.project` label.

### Object types that model Docker

| Type | Value kind | Use |
| --- | --- | --- |
| `docker_container` | free-form reference | A container identified by name or id |
| `docker_network` | CIDR | A Docker network and its subnet as seen by the host |
| `docker_label_selector` | `key` or `key=value` | Containers matched by label, e.g. `com.example.role=web` |

Two dynamic modes act on them: `DynamicMode::DockerLabel` (expand a label
selector to container IPs) and `DynamicMode::DockerNetwork` (expand a network to
its subnet). Dynamics **never re-resolve on their own**: a resolution is stored in
`network_objects.resolution_values` with a timestamp, the compiler emits exactly
what was resolved, and `object.unresolved_dynamic` reports a stale or missing
resolution. A dynamic object that has never been resolved therefore cannot
silently change a deployed policy.

The seeded demonstration environment includes a dynamic group
"Container web tier" with the selector `com.example.role=web` and
`allowUnresolved = true`; `wulfwall policy validate` reports it as a warning
(`group "Container web tier" has no members`,
`dynamic object "Container web tier" has not been resolved`), which is the honest
state of a host where Docker was never queried.

## The published-port bypass

This is the single most important thing to understand about Docker and host
firewalls, so it is stated plainly — and the code states it too.

When a container publishes a port (`docker run -p 443:443`), Docker:

1. installs a **DNAT** rule in the `nat` table's `PREROUTING` chain, rewriting the
   destination address from the host address to the container address, and
2. lets the packet continue through the **`FORWARD`** path, where its own
   `DOCKER-USER` and `DOCKER` chains decide the fate of container traffic.

A packet that is forwarded is never delivered to the host, so it never traverses
the host's **`INPUT`** chain. A rule that allows or denies TCP 443 in `INPUT`
therefore has no effect on a published container port.

Wulfwall compiles policies into an `INPUT` hook chain. That is the right place for
host services and the wrong place for published container ports. Rather than emit
a rule that looks like it protects something it does not, validation emits:

```text
[Warning ] Docker is present on the target: published container ports are DNATed
            in the FORWARD path and are not governed by host INPUT rules
```

with the stable code `docker.published_port_bypass` and the hint:

```text
Model published ports explicitly, or place the service behind the reverse proxy.
```

The finding fires when the policy's assigned node has
`capabilities.docker == true` (`Workspace::validatorOptions()` sets
`options.dockerPresent` from it). It is a warning, not an error, because a Docker
host with no published ports is safe to manage this way — but the operator is
told, and `tst_validation::dockerPresenceWarns` proves the finding is produced.

One caveat the code does **not** distinguish: with Docker's userland proxy enabled
(`docker-proxy` listening on the host, still the default on some configurations) a
published port is additionally served by a process bound to the host address, and
those connections *do* traverse `INPUT`. The validator's message describes the
DNAT/forward path only. Treat the warning as "review this", not as "this port is
definitely ungoverned".

### Where a published port *can* be controlled

| Mechanism | Owner | Wulfwall support |
| --- | --- | --- |
| `DOCKER-USER` chain (evaluated first in the forward path) | Docker, intended for administrator rules | Not managed: outside `table inet ww_wulfwall` |
| `--iptables=false` plus manual rule management | Administrator | Out of scope |
| Binding the published port to a loopback address and proxying | Administrator | Recommended by the hint |
| Reverse proxy in front of the container | nginx/Apache2/Caddy | Discovery only; no write support yet |

## Network-mode limitations

Container traffic does not always pass through the host's filter at all. The
following are documented so that a clean-looking policy is not mistaken for a
guarantee. None of them is modelled specially by Wulfwall today.

| Mode | Why host `INPUT` rules cannot govern it |
| --- | --- |
| `host` | The container shares the host network namespace; there are no published ports, the container's listeners *are* host listeners and do traverse `INPUT`, but container lifecycle changes them without any firewall change |
| `bridge` with published ports | DNAT plus forward path, as described above |
| `bridge` without published ports | Traffic between containers on the same bridge never leaves the bridge and is not filtered by the host's `INPUT` chain |
| `macvlan` | The container gets its own MAC address on the physical segment and talks directly to the switch; the host interface sees nothing to filter |
| `ipvlan` | Similar to macvlan: L2/L3 attachment to the parent interface, no host-side filtering point |
| `none` | No connectivity; nothing to filter |

`LocalDiscovery` classifies interfaces by name and link type (`veth*`, `br-*`,
`docker*`, `virbr*`, `wg*`, `tun*`, `tap*`, VLAN by a dot in the name,
otherwise the kernel's own `info_kind`/`link_type`). An interface is flagged
`dockerManaged` when it is a `veth`, or its name starts with `br-` or `docker`.
**`macvlan` and `ipvlan` interfaces are recorded with their link kind but are not
flagged as Docker-managed**, so the Docker page shows them as ordinary interfaces.
That is a limitation, not a claim.

## Why warn rather than pretend

Two designs were available:

1. Model published ports as `INPUT` allow rules. The GUI would look reassuring and
   the rules would be inert. During an incident the operator would believe a port
   was closed while it was open.
2. Model what the host firewall actually governs, and state clearly what it does
   not.

Wulfwall takes the second. The consequences are visible throughout the product:

- The Docker page shows *evidence* (containers, addresses, published ports), not
  intent.
- Validation produces an explicit warning with a stable code whenever Docker is
  present on the policy's target.
- The NAT policy page states that NAT compilation is a later milestone instead of
  offering an editor that cannot be deployed.
- `KNOWN_LIMITATIONS.md` repeats the limitation in one line, in the same words.

## Docker lifecycle changes never silently rewrite a deployment

There is no Docker event watcher and no background resolver in this build. A
container restart, a new image or a changed label therefore has these consequences
and no others:

- The stored discovery snapshot becomes stale. Nothing is invalidated
  automatically; the Docker page shows the snapshot time
  (`Snapshot taken <timestamp> from <node>`).
- Dynamic objects keep the resolution recorded at the last resolution, because the
  compiler emits `resolution_values` and nothing else.
- A deployment proceeds with exactly the rules the operator reviewed. No path
  exists by which container churn changes a ruleset that was not re-deployed.
- Re-running `wulfwall discover` refreshes the evidence; deploying again is a
  deliberate, visible action with a diff.

That is a deliberate trade: predictable deployments over self-healing ones. The
missing piece — a scheduler that re-resolves dynamic objects and marks revisions
stale — is listed in `ROADMAP.md`.

## What is not supported

| Capability | State |
| --- | --- |
| Controlling `DOCKER-USER` rules | Not implemented |
| Writing compose files or container configuration | Not implemented |
| Starting, stopping or restarting containers | Not implemented and not planned |
| Docker Swarm and Kubernetes objects | Not modelled |
| Rootless Docker specifics | `NodeCapabilities::dockerRootless` exists; discovery does not detect it |
| `macvlan`/`ipvlan` awareness in validation | Not implemented |

## Related reading

- `FIREWALL_BACKENDS.md` — the ownership model for Docker's own tables.
- `THREAT_MODEL.md` — threat 20, the bypass as a known partial mitigation.
- `DATABASE.md` — how discovery evidence is stored.
- `KNOWN_LIMITATIONS.md` — the one-line summary of all of the above.
