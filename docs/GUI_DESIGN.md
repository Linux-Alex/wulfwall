# GUI design

Wulfwall's desktop application is a native Qt Widgets program. It is deliberately
not a web view, not an embedded browser and not a skin over a form stack: the
policy editor is a model/view table with custom painting, and the topology is a
`QGraphicsScene`.

![Policy editor, dark theme](screenshots/policy-editor-dark.png)

## Shell

| Region | Contents |
| --- | --- |
| Brand header | The Wulfwall emblem — the operator's crenellated shield with the wolf and keep, inside a rounded badge (`logo-wulfwall-emblem.svg`), rendered untinted at 34 px on a pale rounded plate in the dark theme (the emblem is dark navy artwork and would otherwise merge into the sidebar) — plus the product name and a one-line tagline |
| Menu bar | File (new object, export, backup, quit), Edit (undo/redo, filter), View (theme, density, docks, reset layout), Policy (validate, preview, deploy), Tools (discovery, integrity check), Help |
| Tool bar | Refresh, Validate, Preview, Deploy, spacer, theme toggle |
| Left navigation | 16 destinations in four groups. Policy (Access policies, NAT policies, Revisions, Deployments) comes first because that is the primary task; then Objects (Network objects); Infrastructure (Firewall nodes, Topology, Interfaces, Routing, Docker, VPN, Reverse proxies); Operations (Dashboard, Monitoring, Logs); System (Settings). The window opens on **Access policies**. Group titles are non-selectable rows. |
| Centre | The active page, in a `QStackedWidget` |
| Right dock (top) | Network objects — searchable tree with icons, drag source for the policy editor |
| Right dock (bottom) | Validation findings and the rule inspector, tabbed together |
| Bottom dock | Live application activity log |
| Status bar | Undo/redo hints, validation summary, database path |

Dock visibility, arrangement, window geometry and the active theme persist in
`$XDG_CONFIG_HOME/wulfwall/wulfwall.ini` through `guiSettings()`.

## Themes

Colours are design tokens (`ThemeTokens` in `gui/Theme.h`), not literals scattered
through widgets. Two palettes are hand-tuned:

| Role | Dark | Light |
| --- | --- | --- |
| Window | `#14161a` | `#f2f3f5` |
| Surface | `#1a1d23` | `#fbfbfc` |
| Base (tables, fields) | `#171a1f` | `#ffffff` |
| Border | `#2b3038` | `#d8dbe1` |
| Text | `#e4e7ec` | `#1f242b` |
| Accent | `#4f9cf9` | `#1f6feb` |
| Danger / Warning / Success | `#e0625e` / `#d9a13b` / `#49b487` | `#c0392b` / `#a9721b` / `#1e8a5f` |

`ThemeManager::apply()` builds a palette (Fusion style), then generates the
stylesheet by substituting `%%token%%` placeholders. Custom painting (chips,
section bands, topology items) reads the same tokens, so a delegate and the
stylesheet cannot drift apart.

Density has two levels: comfortable (13 px font, 30 px rows) and compact
(12 px font, 24 px rows). `ThemeMode::System` follows the platform palette.

## Iconography

83 hand-written SVGs in `resources/icons`, each `24x24` with a single
`stroke="currentColor"` group. `IconProvider` renders them with `QSvgRenderer`
and re-tints the result through `CompositionMode_SourceIn`, so one file serves
every theme colour and every size, with a `(name, colour, size, dpr)` cache.

The visual identity is a shield outline containing a geometric wolf head — a nod
to the name, without turning the application into a themed game.

## Policy editor

![Object library](screenshots/object-library-dark.png)

Columns: `#`, Rule name, Source, Destination, Service, Action, Logging,
Schedule, Interface/Zone, Target, Comment, Check, Hits. There is no separate
*enabled* column: a disabled rule is struck through across the whole row, and its
state is toggled from the context menu or the rule dialog.

**Source** and **Destination** match the IP addresses in the packet. **Interface/Zone** adds an optional match on the firewall interface where the packet arrived. For example, an SSH rule with Source `10.8.0.0/24`, Destination `10.8.0.1`, and Interface `wg0` matches the specified VPN addresses on the WireGuard interface. Leave the column empty for a rule with no additional interface restriction. A policy-wide interface restriction still applies if one is configured. The compiler resolves Interface objects to Linux interface names. A named Security Zone by itself supplies no interface match.

Interaction model:

| Action | How |
| --- | --- |
| Right-click a rule | Insert above/below, duplicate, delete, move up/down, enable/disable, rule properties, remove an object from a column, `Where used` |
| Right-click empty space | Insert rule at end, fit columns to content, select all |
| Add objects to a column | Drag from the object library, or double-click the cell |
| Replace a column | Drop onto the cell (a drop replaces the `Any` wildcard) |
| Remove one object | Cell context menu, `Remove object` |
| Reorder rules | Drag a rule row; a two-pixel accent line shows the insertion point |
| Duplicate | `Ctrl+D`, the Duplicate button, or `Ctrl`-drag |
| Insert | Insert rule button, `Ctrl+Shift+N`, or the rule context menu |
| Enable/disable | The `On` checkbox, or bulk Enable/Disable |
| Rename / comment | Inline edit on the Name and Comment columns |
| Full rule editing | Double-click a non-object column, or Rule properties in the context menu |
| Collapse a section | Click the section header, or double-click it |
| Filter | The filter box in the editor tool bar (matches name, objects, action, comment) |
| Preview the output | Preview button: the generated ruleset with copy-to-clipboard |

Object columns are painted as chips (icon plus name) by `ObjectChipsDelegate`, and
**every object is always visible**: when a cell needs more room it wraps onto
additional lines and the row grows to fit, instead of eliding names or hiding the
overflow behind a `+n` counter. Nothing is truncated — the service column spells out
`HTTPS 443`, because the port is part of a service's identity. Row heights are
recomputed from the *current* column width, so narrowing a column makes the cells
taller and widening it flattens them again. The underlying cell data is a list of
object UUIDs — never rendered text — which is what makes drag and drop and
"Where used" reliable.

A disabled rule is marked by **one continuous line across the whole row**, drawn
over every column, and its chips are dimmed. Per-word text decoration was tried and
rejected: it breaks at chip boundaries and looks nothing like the Forcepoint
console. The action column is painted in one pass with the verdict colour (green
allow, red deny, amber reject), so the label is crisp rather than doubled.

### Working with a single element

| Action | How |
| --- | --- |
| Open a rule's properties | Double-click anywhere on the rule (object cells included) |
| Pick replacement objects | *Choose objects for this column…* in the context menu, or the rule dialog |
| Act on one object in a cell | Right-click the chip: edit that object, remove it from this column, or show the rules that use it |
| Move one object between cells | Drag the chip itself; the drag carries that object, not the row |
| See which rules use an object | *Show in policy table* from the object library, or the chip menu; the tool bar shows a removable *Using: …* filter |

Filtering never removes a section header: the policy keeps its structure, and every
group stays visible while individual rules are hidden — the Forcepoint behaviour.

Section headers span all columns, are painted as a full-width band with a
collapse glyph, and their collapsed state is persisted per section.

Validation results appear in the Check column (severity icon plus count), in the
tooltip, in the inspector, and in the validation dock, where activating a finding
jumps to the offending rule.

## Docks

The four panels (Network objects, Validation, Inspector, Activity log) are dockable and
carry their own title bar: the panel name plus a detach and a close button. Those
buttons are Wulfwall widgets, not the platform's dock buttons, because the style draws
its own glyph inside a frame — small, framed and impossible to restyle. Each is a plain
⨯ in a 24 px target, tinted with the theme like any other icon, with a hover tint and no
border. The title bar ignores mouse presses so dragging a panel still works.

## Object library

The library is a searchable tree grouped by category (Addresses, Services,
Schedules, Groups) with icons per object type; a group expands into its members,
nested to the depth the validation engine allows. It is available both as the
**Network objects** page and as the right-hand dock, so objects can be dragged
into the editor from wherever the operator is working.

| Action | How |
| --- | --- |
| Search | Search field above the tree (name, value or tag) |
| Create | Tool bar *New object* |
| Edit | Double-click an object, or the context menu |
| Delete | Tool bar or context menu; refused while a rule still references it |
| Where used | Every rule and group that references the object |
| Add to group | Adds the selection to an existing static group, with a cycle check |
| Drag into a rule | Drag onto a column cell, or onto a section header to create a rule |

A fresh database also receives a **starter catalogue** of 70 objects: common TCP
and UDP services (HTTP, HTTPS, SSH, DNS, SMTP, IMAPS, PostgreSQL, MySQL, Redis,
Elasticsearch, Prometheus, Grafana, WireGuard, OpenVPN, ...), ICMP types, bare IP
protocols (TCP, UDP, ICMP, GRE, ESP, AH, SCTP, VRRP, OSPF) and the private address
ranges, plus ready-made groups such as *Web services*, *Management services*,
*Database services*, *VPN services* and *Private networks*. The catalogue is
idempotent: it only adds objects whose name and type are missing, so operator edits
are never overwritten.

## Keyboard

| Shortcut | Action |
| --- | --- |
| `Ctrl+N` | New object |
| `Ctrl+Z` / `Ctrl+Shift+Z` | Undo / redo |
| `Ctrl+F` | Focus the rule filter |
| `Ctrl+Shift+N` | Insert rule above the selection |
| `Ctrl+D` | Duplicate selected rules |
| `Ctrl+C` | Copy selected rules as portable JSON |
| `Delete` | Delete selected rules (with confirmation) |
| `F5` | Validate the policy |
| `Ctrl+T` | Toggle dark/light |
| `F2` / `Return` | Inline edit the focused cell |

## Deployment dialog

![Deployment dialog](screenshots/deploy-dialog.png)

*Policy ▸ Deploy* (and the tool bar button) opens a dialog that renders the whole
plan before anything runs: the compiled artefact, a unified diff against what the
target currently runs, and the *Backend* group.

| Control | Behaviour |
| --- | --- |
| Backend combo | *Simulated — rehearse in a private sandbox* (default) or *Live nftables — this machine's kernel* |
| Persist to | Path the live backend writes so the ruleset survives a reboot (`/etc/nftables.d/wulfwall.nft` by default); only shown for the live backend |
| Consent checkbox | *I understand that the deployed rules take effect on this machine now*; **Deploy stays disabled until it is ticked**, so choosing the live backend is never a single click |
| Rehearse (dry run) | Runs the staged workflow without applying: probe, compile, diff, validate; nothing is written, armed or applied, even when the diff is empty |
| Deploy | Runs the deployment and lists every stage with ✔ or ✕, then the outcome |

Production nodes additionally require the node name to be typed before *Deploy*
is enabled, and the dialog states which revision would be deployed and whether it
is approved.
## Pages

| Page | Content |
| --- | --- |
| Dashboard | The full painted emblem beside the page title (the one place with room for it), four metric cards, outstanding validation, node table, recent audit activity |
| Firewall nodes | Node table with environment, connection, backend, kernel, last discovery; detail line with capabilities |
| Access policies | The policy editor, with the policy selector in its tool bar |
| NAT policies | Table of translation rules (kind, source, destination, service, target, comment) with New / Edit / Duplicate / Delete / Enable / Disable / Preview; the policy selector lists NAT policies only, so editing NAT never disturbs the access editor |
| Network objects | Object tree with nested groups, create/edit/delete, "Where used", add-to-group |
| Topology | `QGraphicsScene` of internet, nodes, discovered interfaces, containers and known VPN/Docker networks; draggable; exports PNG/SVG |
| Interfaces / Routing / Docker / VPN / Proxies / Monitoring | Tables fed by the last discovery snapshot |
| Logs | Application log (follow, clear, copy) and the audit trail table |
| Revisions | Capture a revision, approve or reject it, compare two of them (compiled diff), restore one into the draft; the list shows number, state, summary and author. Approve is enabled only for a `validated` revision, Reject never for a `deployed` one |
| Deployments | Deployment history with the recorded diff |
| Settings | **Appearance** for visual preferences, **Updates** for the desktop, agents and geographic data, **Workspace** for database backups and deployment safety |

## Accessibility and density

- Everything reachable from the keyboard; the navigation list is focusable and
  arrow-navigable.
- Information is never conveyed by colour alone: severity also has an icon and a
  text label, and action colouring is paired with the verdict text.
- Row height and font size come from the density setting rather than fixed pixels.

## Verifying the layout without a display

`wulfwall-gui --capture-pages <dir>` renders all 16 pages to PNG (and
`--screenshot <file>` renders just the window) using `QT_QPA_PLATFORM=offscreen`.
`scripts/verify-build.sh --screenshots <dir>` runs it after the tests, which is how
the images in this document were produced.
