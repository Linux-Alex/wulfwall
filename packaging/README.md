# Packaging

A Debian package is produced from the release preset. Nothing on the system is touched to
build it and nothing is installed by the build.

```bash
./scripts/build-deb.sh                 # writes build/release/wulfwall_<version>_<arch>.deb
./scripts/build-deb.sh --output /tmp   # or somewhere else
```

The script configures the `release` preset, builds it, and asks CPack for a `.deb`.

## What the package contains

| Path | Content |
| --- | --- |
| `/usr/bin/wulfwall` | The CLI |
| `/usr/bin/wulfwall-gui` | The desktop application |
| `/usr/share/applications/org.wulfwall.Wulfwall.desktop` | Desktop entry |
| `/usr/share/icons/hicolor/{16..512}/apps/wulfwall.png`, `.../scalable/apps/wulfwall.svg` | Icon set rendered from the brand emblem |
| `/usr/share/metainfo/org.wulfwall.Wulfwall.metainfo.xml` | AppStream metadata |
| `/usr/share/wulfwall/agent-updates/` | Signed update setup scripts and the release public key |
| `/usr/share/doc/wulfwall/` | README, LICENSE, CHANGELOG and every document in `docs/` |

## What it deliberately does not contain

- **No service, timer or unit.** Wulfwall is an application, not a daemon; nothing starts
  by itself and nothing changes the firewall after an upgrade.
- **No firewall rules.** Installing the package touches no nftables or iptables state.
- **No network listener.** Nothing listens, nothing phones home.
- **No privileges.** The GUI runs as the operator who starts it; privileged work happens on
  the target through the agent helper, which is created by `wulfwall nodes bootstrap`.

## Dependencies

| Kind | Packages |
| --- | --- |
| Qt 6 | Core, GUI, Widgets, SQL with the SQLite driver, Network, Concurrent, SVG and SVG Widgets. The minimum runtime version is set by the build toolchain. Core modules accept either Debian package spelling, such as `libqt6gui6t64` or `libqt6gui6`. |
| Managed tooling | `nftables`, `iptables`, `iproute2`, `openssh-client` |
| Recommended | `docker.io` / `docker-ce`, `wireguard-tools`, `nginx` |

## Clean-container smoke test

Use an `ubuntu:26.04` container to exercise the packaged applications.

```bash
docker run --rm -v "$PWD/build/release:/pkg:ro" ubuntu:26.04 bash -c '
    apt-get update -qq && apt-get install -y /pkg/wulfwall_0.2.2_amd64.deb
    wulfwall --version
    WULFWALL_DATA_DIR=/tmp/ww wulfwall status
    QT_QPA_PLATFORM=offscreen wulfwall-gui --capture-pages /tmp/pages
'
```

which checks that the binaries run against the distribution's Qt, that the desktop entry,
icons and metadata land where the desktop looks for them, that a fresh database is created
under the user's own XDG directory, and that every GUI page renders.

Still missing: AppImage, an RPM, a systemd unit for the rollback arming that the remote
nftables backend currently does with a detached script, and a signed repository.
