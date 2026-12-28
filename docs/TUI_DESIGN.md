# TUI design

## Status

The terminal frontend is **not included** in the 0.2.0 Debian package.

`WULFWALL_BUILD_TUI` defaults to `OFF`, and the reference system does not have
FTXUI installed (`libftxui-dev` 5.0.0 exists in the distribution repository but
was not installed, because installing system packages requires the operator's
approval). `src/frontends/tui/` is therefore not created and `wulfwall tui`
reports:

```text
error: the terminal frontend is not built in this configuration; rebuild with
-DWULFWALL_BUILD_TUI=ON and FTXUI installed
```

No stub window, no fake rendering and no placeholder widget exists for it.
Everything the TUI needs, however, is already in the shared core.

## Why FTXUI

The requirement names FTXUI as the candidate, and it fits the constraints:

- header-only-friendly C++20 library, no web runtime, no scripting host;
- real mouse support (`CapturedMouse`), focus handling and scrollable containers;
- works over a plain text terminal, so it survives SSH sessions, `tmux` and
  `Konsole` without a compositor;
- reserves keyboard alternatives for every pointer interaction, which matches the
  project's accessibility requirement.

The alternatives considered were notcurses (heavier, graphics-oriented) and a
hand-rolled ANSI renderer (more code to make accessible). Neither adds anything
for this application.

## Intended interaction model

| Region | Behaviour |
| --- | --- |
| Left panel | Node list and object library in a tabbed, scrollable tree |
| Centre | Policy table: one row per rule, object columns rendered as bracketed chips |
| Right panel | Inspector and validation findings |
| Bottom panel | Live log and deployment progress, following the `LogBus` |
| Status bar | Database path, validation summary, keyboard hints |

| Operation | Keyboard | Mouse |
| --- | --- | --- |
| Select rule | arrows / `j` `k` | click |
| Move rule | `Alt+Up` / `Alt+Down` | drag the row |
| Add object to a column | `o` opens the picker | drag from the library panel |
| Duplicate rule | `Ctrl+D` | context menu |
| Toggle rule | `space` | click the checkbox glyph |
| Collapse section | `Enter` on a section row | click the header |
| Filter | `/` | click the filter field |
| Validate / deploy | `F5` / `Ctrl+P` | menu item |

Terminal drag and drop is implemented as an explicit "pick up then place"
operation (select objects, then activate a target column) rather than relying on
terminal mouse-motion reporting, which is unreliable across multiplexers.

## Authentication and MFA

The TUI must support interactive keyboard-interactive authentication for SSH.
Because the terminal already owns `stdin`/`stdout`, the transport design in
`docs/SSH_TRANSPORT.md` requires a PTY for those flows; the TUI will hand the
terminal over for the authentication exchange and take it back afterwards, then
restore the screen.

## What already exists for it

- `application::Workspace` — one facade for data, validation and compilation.
- `application::CommandStack` — undo/redo without any Qt Widgets dependency.
- `core::LogBus` — the same log stream the GUI consumes.
- `validation::PolicyValidator` and `compiler::NftablesCompiler` — identical results
  to the GUI, because both call the same code.
- `deployment::DeploymentEngine` — the same staged workflow, driven by callbacks
  that a TUI renders as a progress panel.

## Work required

1. Add `src/frontends/tui/` with an FTXUI screen, a layout and an event loop.
2. Wrap `Workspace` mutations in FTXUI components; reuse `CommandStack` for undo.
3. Implement the object picker and the multi-select column editor.
4. Add PTY handover for SSH authentication once the transport exists.
5. Add a `ctest` target that drives the TUI in a pty and asserts the rendered
   buffer, so the interface is testable without a human.
