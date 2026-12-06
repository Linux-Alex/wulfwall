# Packaging status

**No distribution package is produced in this build.** This directory documents
the intended layout so the packaging work has a defined shape.

| Artefact | Status |
| --- | --- |
| Native build via CMake + Ninja | Implemented (`docs/BUILD.md`) |
| `cmake --install` to a prefix | Implemented: installs `wulfwall` and `wulfwall-gui` into `bin/` |
| Headless build (CLI only) | Implemented: `-DWULFWALL_BUILD_GUI=OFF` |
| Debian/Ubuntu package | Not implemented |
| AppImage | Not implemented |
| systemd unit for the deployment helper | Not implemented (design in `docs/ROLLBACK.md`) |

## Intended layout

```text
packaging/
├── debian/            control, rules, install manifests (via CPack DEB)
├── appimage/          AppRun, desktop entry, icon
└── systemd/           wulfwall-rollback@.service, wulfwall-rollback-guard.timer
```

## Requirements a package must satisfy

- The GUI must never run as root. Privileged operations belong to a narrowly
  scoped helper, not to the desktop process (`docs/THREAT_MODEL.md`).
- The CLI and GUI share one database under `$XDG_DATA_HOME/wulfwall` with mode `0700`;
  the package must not create a world-writable directory.
- No network listener and no telemetry may be introduced by packaging.
