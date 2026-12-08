# Wulfwall Icon Set

A coherent, geometric icon set for the **Wulfwall** Linux network-security
management desktop application. The set is rendered by Qt's `QSvgRenderer` and
tinted at runtime, so every icon is drawn in `currentColor` only and carries no
baked-in palette.

All icons are **original work**, created for this project, and are released under
the project's **MIT licence** (see the repository `LICENSE` file).

## Technical contract

These rules are mandatory: the Qt renderer and the runtime tinting pipeline
depend on them.

| Rule | Value |
| --- | --- |
| Canvas | `viewBox="0 0 24 24"`, `width="24"`, `height="24"` |
| Grid | 24 x 24 units, artwork kept inside a ~2 unit padding |
| Stroke | `stroke="currentColor"`, `stroke-width="1.6"` |
| Caps / joins | `stroke-linecap="round"`, `stroke-linejoin="round"` |
| Fill | `fill="none"` on the root group; `fill="currentColor"` only for small solid dots and marks |
| Colour | never hardcoded — no hex values, no named colours; everything follows `currentColor` so the theme can tint dark/light |
| Forbidden | no `xmlns:xlink`, no `<image>`, no embedded raster, no filters, no gradients, no `<text>` |
| Weight | one consistent stroke weight; recognisable down to 16 x 16 (object icons down to 14 x 14) |
| Size | every file stays well under 1.5 KB, valid XML, no comments |

Every file has the same skeleton:

```svg
<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24">
  <g fill="none" stroke="currentColor" stroke-width="1.6"
     stroke-linecap="round" stroke-linejoin="round">
    <!-- geometry -->
  </g>
</svg>
```

Dashed or dotted detail (zones, tunnels, VPN peers, unknown status, the
deployment tray) is expressed with `stroke-dasharray` on an inner `<g>`, so the
stroke colour, width and caps stay inherited from the root group.

## Naming convention

```
<group>-<name>.svg
```

* lower case only, words separated by a single hyphen, `.svg` extension;
* `<group>` is one of `logo`, `nav`, `object`, `action`, `status`, `state`,
  `theme`, `density`;
* `<name>` is the concept or the UI target, singular and descriptive
  (`nav-access-policy`, `object-vpn-peer`, `action-eye-off`);
* multi-word names are hyphenated, never camelCase or underscored.

Loading in Qt:

```cpp
QIcon icon(QStringLiteral(":/icons/nav-access-policy.svg"));
```

Recommended sizes: 16 (inline rows, tree views), 20 (toolbars), 24 (navigation
rail), 32 and up for the brand emblem.

## Wolf / brand

These four are the exception to the contract above: they are **painted** marks,
not `currentColor` glyphs. They carry their own palette, are rendered untinted by
`IconProvider::brandPixmap()` (or used verbatim as `data:`-free SVG files), and have
a dark rim so the same file reads on both the dark and the light theme.

| File | Intended use |
| --- | --- |
| `logo-wulfwall-icon.svg` | The mark for small sizes: hand-simplified artwork with its own gradients and a pale rim, readable from 16 px up. Its viewBox (`3.8 3.8 40.4 40.4`) is cropped to the artwork so there is no transparent margin: the mark uses the whole tile it is given. Sidebar header and window icon. |
| `logo-wulfwall-emblem.svg` | The full painted emblem: crenellated shield, wolf and keep inside a rounded badge, traced from the operator's artwork (448 x 437, 42 paths, 8 tones). Dashboard banner and About dialog, where there is room for it. |
| `logo-wulfwall-emblem-shield.svg` | The same emblem without the badge frame (397 x 448, 32 paths). Kept for a one-line swap if the bare shield reads better at large sizes. |

## Navigation (main sections)

| File | Intended use |
| --- | --- |
| `nav-dashboard.svg` | Overview page: four tiles, one highlighted as the active tile. |
| `nav-nodes.svg` | Managed nodes: two rack units with status LEDs. |
| `nav-access-policy.svg` | Access-control policy list: shield with rule rows. |
| `nav-nat-policy.svg` | NAT policy list: two arrows exchanging direction. |
| `nav-objects.svg` | Objects library: stacked layers. |
| `nav-topology.svg` | Topology / network map: three connected nodes. |
| `nav-interfaces.svg` | Interface configuration: network card with link LEDs. |
| `nav-routing.svg` | Routing tables: signpost with two diverging arrows. |
| `nav-docker.svg` | Docker / container management: container box with stacked crates. |
| `nav-vpn.svg` | VPN configuration: padlock inside a tunnel arch. |
| `nav-proxy.svg` | Proxy / reverse proxy: arrow loop through a box. |
| `nav-monitoring.svg` | Monitoring and metrics: pulse line in a frame. |
| `nav-logs.svg` | Log viewer: document with ruled lines and a cursor arrow. |
| `nav-revisions.svg` | Configuration revisions / history: clock with a circular arrow. |
| `nav-deployments.svg` | Deployments: upward arrow into a dashed tray. |
| `nav-settings.svg` | Application settings: 8-tooth gear with hollow centre. |

## Object types (policy rule cells, 14 px legible)

| File | Intended use |
| --- | --- |
| `object-host.svg` | Single host / endpoint object. |
| `object-subnet.svg` | IPv4/IPv6 subnet or CIDR block. |
| `object-range.svg` | Address range with inclusive end ticks. |
| `object-fqdn.svg` | FQDN / hostname pattern. |
| `object-mac.svg` | MAC address object. |
| `object-interface.svg` | Interface object (port with contact teeth). |
| `object-zone.svg` | Zone object (dashed boundary with shield). |
| `object-container.svg` | Container primitive (crate with seam). |
| `object-docker-network.svg` | Docker network object (linked crates). |
| `object-label.svg` | Label / tag object with hole. |
| `object-vpn-peer.svg` | VPN peer (endpoint linked to a shield). |
| `object-vpn.svg` | VPN tunnel primitive (tunnel with padlock). |
| `object-service.svg` | Service / port object (plate with notch). |
| `object-icmp.svg` | ICMP / ping probe. |
| `object-protocol.svg` | Protocol or protocol stack. |
| `object-schedule.svg` | Time-window / schedule object. |
| `object-group.svg` | Static object group. |
| `object-group-dynamic.svg` | Dynamic object group (membership refresh). |

## UI actions and states

| File | Intended use |
| --- | --- |
| `action-add.svg` | Create a new item. |
| `action-remove.svg` | Remove a row or entry. |
| `action-edit.svg` | Edit the selected item. |
| `action-delete.svg` | Delete permanently (destructive). |
| `action-duplicate.svg` | Duplicate / clone an entry. |
| `action-refresh.svg` | Reload or re-fetch data (clockwise). |
| `action-search.svg` | Search field and search toggle. |
| `action-filter.svg` | Filter panel / filter chip. |
| `action-save.svg` | Persist the current draft. |
| `action-undo.svg` | Undo the last change. |
| `action-redo.svg` | Redo the last undone change. |
| `action-deploy.svg` | Push configuration to nodes (rocket). |
| `action-rollback.svg` | Return to a previous revision (counter-clockwise). |
| `action-validate.svg` | Validate configuration (check in a panel). |
| `action-compare.svg` | Compare two revisions side by side. |
| `action-import.svg` | Import configuration into the workspace. |
| `action-export.svg` | Export configuration out of the workspace. |
| `action-lock.svg` | Lock a rule or resource. |
| `action-unlock.svg` | Unlock a rule or resource. |
| `action-copy.svg` | Copy to clipboard. |
| `action-paste.svg` | Paste from clipboard. |
| `action-cut.svg` | Cut to clipboard. |
| `action-more.svg` | Overflow menu (three dots). |
| `action-expand.svg` | Expand a tree row or panel (chevron down). |
| `action-collapse.svg` | Collapse a tree row or panel (chevron right). |
| `action-close.svg` | Close a dialog, tab or banner. |
| `action-eye.svg` | Reveal or show details / secrets. |
| `action-eye-off.svg` | Hide details / secrets. |
| `action-warning.svg` | Non-fatal warning banner and row badge. |
| `action-error.svg` | Error banner and validation failure. |
| `action-info.svg` | Informational hint and tooltip header. |
| `action-success.svg` | Successful validation or operation. |
| `action-shield-check.svg` | Policy enforced / rule is compliant. |
| `action-ssh.svg` | Open an interactive SSH session (framed prompt). |
| `action-terminal.svg` | Local terminal / console prompt. |
| `status-online.svg` | Node or peer is up (filled dot). |
| `status-offline.svg` | Node or peer is down (hollow dot). |
| `status-degraded.svg` | Node or peer is degraded (notched dot). |
| `status-unknown.svg` | State not reported yet (dotted circle). |
| `state-drag-handle.svg` | Drag handle for reordering rule rows. |
| `state-locked-rule.svg` | Rule is locked against editing. |
| `state-disabled.svg` | Rule or feature is disabled. |
| `theme-dark.svg` | Switch to the dark theme (crescent). |
| `theme-light.svg` | Switch to the light theme (sun). |
| `density-compact.svg` | Compact table density. |
| `density-comfortable.svg` | Comfortable table density. |

## Maintenance notes

* Keep every file self-contained: one SVG, one root group, no external
  references, no CSS blocks.
* Add a new icon by copying the skeleton above and staying inside the 2 unit
  padding; never change `stroke-width` to compensate for a busy drawing —
  simplify the drawing instead.
* Icons are tinted through `currentColor`, so never set a literal colour, and
  never rely on a fill other than `currentColor` for accent dots.
* Pair every state icon with a text label in the UI: colour and shape alone must
  not carry meaning.
