# Building

Every command in this document was executed on the reference machine with the
versions below. Commands that only *should* work are marked as such.

## Verified toolchain

| Component | Version used |
| --- | --- |
| Distribution | Ubuntu 26.04.1 LTS |
| Compiler | GCC 15.2.0 (`/usr/bin/c++`) |
| CMake | 4.2.3 |
| Generator | Ninja 1.13.2 |
| Qt | 6.10.2 |
| Language standard | C++23, extensions off |

The build requires CMake 3.24 or newer and Qt 6.5 or newer. Newer minor versions
of GCC, Clang, CMake and Qt are expected to work; they are simply not what was
tested here.

## Qt modules

```cmake
find_package(Qt6 6.5 REQUIRED COMPONENTS Core Network Sql Concurrent)
find_package(Qt6 6.5 QUIET    COMPONENTS Test)
find_package(Qt6 6.5 QUIET    COMPONENTS Gui Widgets Svg SvgWidgets)
```

| Module | Needed by | Consequence when missing |
| --- | --- | --- |
| `Core`, `Network`, `Sql`, `Concurrent` | `wulfwall_core` | Configure fails |
| `Test` | test suite | Warning, `WULFWALL_BUILD_TESTS` forced `OFF` |
| `Gui`, `Widgets`, `Svg`, `SvgWidgets` | `wulfwall-gui` | Warning, `WULFWALL_BUILD_GUI` forced `OFF` |

On Debian/Ubuntu the modules come from `qt6-base-dev`,
`qt6-base-dev-tools` and `libqt6svg6-dev`. Install `libarchive-dev` for the desktop's geographic range importer.

## Presets

`CMakePresets.json` defines four configure, build and test presets. Build
directories are `build/<preset>`.

| Preset | Build type | GUI | Tests | Sanitizers | `-Werror` |
| --- | --- | --- | --- | --- | --- |
| `debug` | Debug | on | on | off | off |
| `release` | Release | on | **off** | off | **on** |
| `asan` | Debug | on | on | **on** | off |
| `headless` | Debug | **off** | on | off | off |

```bash
cmake --preset debug
cmake --build --preset debug
ctest --preset debug

cmake --preset release
cmake --build --preset release

cmake --preset asan
cmake --build --preset asan
ctest --preset asan

cmake --preset headless
cmake --build --preset headless
ctest --preset headless
```

There is no test preset for `release` because that preset disables the test
suite.

A successful `debug` configure prints a summary worth checking:

```text
-- Wulfwall core: 106 source files
-- Wulfwall resources: 86 files

-- Wulfwall 0.2.1 - Unified Network Security Management
--   build type ......... Debug
--   compiler ........... GNU 15.2.0
--   Qt ................. 6.10.2
--   GUI frontend ....... ON
--   CLI frontend ....... ON
--   TUI frontend ....... OFF
--   tests .............. ON
--   sanitizers ......... OFF
--   install prefix ..... /usr/local
```

## Build artefacts

| Target | Path in `build/<preset>` |
| --- | --- |
| Core library | `src/libwulfwall_core.a` |
| Desktop application | `src/frontends/gui/wulfwall-gui` |
| Command line tool | `src/frontends/cli/wulfwall` |
| Test executables | `tests/tst_*` |
| Compilation database | `compile_commands.json` |

The SVG icons and the generated stylesheet are compiled into
`wulfwall_core` through `qt_add_resources`; there is no runtime resource
directory to install.

## CMake options

| Option | Default | Effect |
| --- | --- | --- |
| `WULFWALL_BUILD_GUI` | `ON` | Build the Qt Widgets frontend |
| `WULFWALL_BUILD_CLI` | `ON` | Build the command line frontend |
| `WULFWALL_BUILD_TUI` | `OFF` | Add `src/frontends/tui` — **this directory does not exist in this build**, so turning it on fails at configure time |
| `WULFWALL_BUILD_TESTS` | `ON` | Build and register the Qt Test executables |
| `WULFWALL_WERROR` | `OFF` | Add `-Werror` (set by the `release` preset) |
| `WULFWALL_ENABLE_SANITIZERS` | `OFF` | AddressSanitizer + UndefinedBehaviorSanitizer (set by the `asan` preset) |
| `WULFWALL_BUILD_TOOLS` | `OFF` | Declared for developer helper tools; nothing references it yet |

Any option can be set on a manual configure:

```bash
cmake -S . -B build/custom -G Ninja \
      -DCMAKE_BUILD_TYPE=RelWithDebInfo \
      -DWULFWALL_BUILD_GUI=OFF \
      -DWULFWALL_WERROR=ON
cmake --build build/custom
```

## Compiler warnings

`cmake/WulfwallWarnings.cmake` defines an INTERFACE target applied to the core,
both frontends and every test. For GCC and Clang:

```text
-Wall -Wextra -Wpedantic -Wnon-virtual-dtor -Wold-style-cast -Wcast-align
-Wcast-qual -Wunused -Woverloaded-virtual -Wdouble-promotion -Wformat=2
-Wimplicit-fallthrough -Wnull-dereference -Wmisleading-indentation -Wextra-semi
-Wlogical-op -Wduplicated-branches -Wshadow -Wundef
```

MSVC receives `/W4 /permissive-`. The `debug` and `headless` presets build
warning-free with this set; `release` turns warnings into errors.

## Sanitizers

`cmake/WulfwallSanitizers.cmake` compiles and links with:

```text
-fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=undefined
```

ThreadSanitizer is deliberately not offered: it conflicts with AddressSanitizer
and is not part of the standard workflow. Running the suite under the `asan`
preset is the expected way to check the parsers and the command layer:

```bash
cmake --preset asan && cmake --build --preset asan && ctest --preset asan
```

## Warnings as errors

`-DWULFWALL_WERROR=ON` is what the `release` preset uses. It is not the default
for development builds, so a new warning does not block day-to-day work, but a
release build will not pass unless the tree is clean.

## Install

The default prefix is `/usr/local` and `CMAKE_INSTALL_BINDIR` is `bin`.

```bash
cmake --install build/release --prefix /tmp/ww-prefix
```

The install includes the executables and documentation. With the GUI enabled,
it also includes the desktop entry, icons and AppStream metadata. Use
`./scripts/build-deb.sh` to build a Debian package from the release preset.

## Developer flags

`wulfwall-gui` has developer flags for build verification and documentation capture.

| Flag | Effect |
| --- | --- |
| `--screenshot <path>` | Grab the main window to a PNG after 700 ms and quit |
| `--capture-pages <directory>` | Visit all 16 navigation pages at 1461 × 938, write `NN-<icon-name>.png` for each, then quit |
| `--expanded-demo` | Seed a new database with longer Access and NAT policies, sample revision and rehearsal history, and example Docker and Apache discovery results |

```bash
demo_dir=$(mktemp -d)
QT_QPA_PLATFORM=offscreen WULFWALL_CONFIG_DIR="$demo_dir/config" \
    WULFWALL_DATA_DIR="$demo_dir/data" ./build/debug/src/frontends/gui/wulfwall-gui \
    --expanded-demo --db "$demo_dir/demo.wwdb" --capture-pages "$demo_dir/shots"
```

The capture writes `00-nav-dashboard.png` through `15-nav-settings.png` without a display server.
The expanded demo requires a new database path. To reopen it, pass `--db` with the same
path and omit `--expanded-demo`. The rehearsal and discovery records are sample data.

Both frontends accept `--db <path>`; see `CLI_REFERENCE.md` for the rest of the
command line interface.

## Data locations

| Purpose | Default location |
| --- | --- |
| Configuration database | `~/.local/share/wulfwall/wulfwall.wwdb` |
| Deployment artefacts and backups | `~/.local/state/wulfwall/artifacts/` |
| GUI preferences | `core::Paths::settingsPath()` → `~/.config/wulfwall/wulfwall.ini` |

The database path is the generic XDG data directory (`QStandardPaths::GenericDataLocation`)
plus a fixed `wulfwall` component, resolved by `core::Paths::dataDir()`. The generic
location is used on purpose: the GUI, CLI and TUI have different
`QCoreApplication::applicationName()` values and must still open one shared file.
Set `WULFWALL_DATA_DIR` to relocate the data directory (state follows it), pass
`--db` for an
explicit database file. Running `wulfwall-gui` without `--db` resolves a
*different* default (based on the `wulfwall-gui` application name) from the CLI;
`wulfwall gui` passes `--db` explicitly so both use the same file.

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| `add_subdirectory given source "src/frontends/tui" which is not an existing directory` | `-DWULFWALL_BUILD_TUI=ON` was passed. The TUI is not part of this build; leave the option off (`TUI_DESIGN.md`) |
| `Qt Widgets/Gui/Svg not found - disabling WULFWALL_BUILD_GUI` | Missing `qt6-base-dev` / `libqt6svg6-dev`. Install them, or accept a headless build |
| `Qt Test not found - disabling WULFWALL_BUILD_TESTS` | Qt Test component missing; `ctest` will have nothing to run |
| `Could NOT find Qt6 (missing: Qt6_DIR)` | No Qt 6 development package, or `CMAKE_PREFIX_PATH` does not point at it |
| `refusing to trust symbolic link` in a GUI dialog | A private path (data directory, backup target, import file) is a symlink. Replace it with a real directory or file |
| `cannot open ... database file does not exist` | `--db` points at a file that does not exist and the connection was opened read-only |
| `database schema is version N but M is required` | The file was created by an older build and opened read-only. Open it read-write once so migrations run |
| `another deployment for this node is in progress` | A stale `deployment.lock` in the node's artefact directory; `QLockFile` treats it as stale after 120 s |
| Tests fail to start with a Qt platform plugin error | Run them through `ctest`, which sets `QT_QPA_PLATFORM=offscreen`; a manual run needs the same variable |
| Nothing appears on stdout from the CLI | `--quiet` suppresses informational output; errors still go to stderr |
| `wulfwall nodes add ...` always reports `requires --name` | A known CLI defect: the global option parser consumes unregistered subcommand options before the subcommand sees them. Recorded in `KNOWN_LIMITATIONS.md` |

## Related reading

- `TESTING.md` — running and extending the test suite.
- `DATABASE.md` — schema, migrations and the concurrency contract.
- `KNOWN_LIMITATIONS.md` — everything this build does not do.
