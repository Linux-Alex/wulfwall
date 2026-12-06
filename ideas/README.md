# Logo ideas

This folder holds logo concepts for Wulfwall. **The application currently uses
`wulfwall-logo.svg`, the mark supplied by the operator** (also copied to
`resources/icons/logo-wulfwall.svg`, with a dark-surface variant in
`logo-wulfwall-dark.svg`). Everything else here is a proposal, not used by the app.

| File | Idea | Notes |
| --- | --- | --- |
| `wulfwall-logo.svg` | **In use.** Shield with a stylised wolf head, four-tone blue-grey palette | Operator's own mark; reads at 16 px; works as a flat monochrome silhouette too |
| `logo-concept-01-hex-shield.svg` | Hexagonal shield, wolf-eye slit | More technical/hexagonal; lighter than the current mark |
| `logo-concept-02-monogram-w.svg` | W monogram inside the shield | Strong at small sizes; letterform does the work |
| `logo-concept-03-wall.svg` | Battlement wall with wolf silhouette | Leans into the `-wall` half of the name |
| `logo-concept-04-ring-node.svg` | Shield built from a network ring | Says `network` rather than `wolf` |
| `logo-concept-05-wolf-head.svg` | Geometric wolf head, no shield | Most direct animal mark; weaker `wall` association |
| `logo-concept-06-keystone.svg` | Keystone with keyhole | Architectural; reads as `security` immediately |
| `logo-concept-07-signal.svg` | Shield with traffic-flow chevrons | Suggests policy flow through a boundary |
| `logo-concept-08-grid.svg` | Nine-tile grid, no shield | Modern app-icon feel (rounded square) |
| `logo-concept-09-runes.svg` | Rune-like W in an angular wall badge | Medieval hint without becoming a game |
| `logo-concept-10-arrowwall.svg` | Traffic stopped at a wall | Clearest `firewall` metaphor, least heraldic |
| `logo-concept-11-lock-shield.svg` | Shield-padlock with wolf-ear crest | Combines lock and wolf; busiest of the set |
| `logo-concept-12-diamond.svg` | Layered shield diamond | Compact, geometric, high contrast |
| `logo-concept-wolf-shield.svg` | Earlier generated wolf-shield outline (single stroke) | Monochrome, tints with the theme |

## Technical notes

- All files are `256x256` viewBox SVGs with no external references, gradients or
  filters, so they render identically in `QSvgRenderer` and in a browser.
- The in-use mark carries its own palette and is rendered **untinted** by
  `IconProvider::brandPixmap()`. Theme-aware variants should keep the same
  geometry and change only the fills, like `logo-wulfwall-dark.svg` does.
- Judged criteria, in order: legibility at 16 px, distinction from generic
  `shield + padlock` security logos, a hint of the wolf without illustration, and
  a silhouette that still reads when flattened to one colour (for favicons and
  tray icons).
