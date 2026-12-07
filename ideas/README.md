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
| **`logo-concept-13-crenellated-shield-wolf.svg`** | **Crenellated shield containing a wolf head** | Wolf plus wall in one closed shape; reads at 16 px |
| **`logo-concept-14-wolf-negative-wall.svg`** | **Wolf silhouette in the negative space of a wall** | Most literal wolf-plus-wall; strong at large sizes |
| **`logo-concept-15-wall-band-eye.svg`** | **Shield, battlement band, wolf-eye slit** | Cleanest shield variant; the band reads as masonry |
| **`logo-concept-16-blocks-w.svg`** | **Monogram W assembled from wall blocks** | Closest to concept 2, with the wall as material |
| **`logo-concept-17-gate-arch-wolf.svg`** | **Wolf head inside a gate arch** | Town-gate metaphor; very legible silhouette |
| **`logo-concept-18-wolf-merlon-mark.svg`** | **Wolf head between two merlons** | Compact app-icon shape, survives 16 px |
| **`logo-concept-19-ear-crest.svg`** | **Wolf-ear crest above a battlement** | Heraldic but restrained; strong vertical rhythm |
| **`logo-concept-20-flat-wolf-band.svg`** | **Flat wolf head carved out of a wall band** | Most modern/flat; good for UI headers |
| **`logo-concept-21-hex-badge.svg`** | **Hexagonal badge, crenellated top, wolf eye** | Technical badge; hex reads as network | 
| **`logo-concept-22-notch-rim.svg`** | **Shield with notched rim and bold wolf head** | Boldest shield; notches carry the wall idea |
| `logo-concept-wolf-shield.svg` | Earlier generated wolf-shield outline (single stroke) | Monochrome, tints with the theme |

## Technical notes

- All files are `256x256` viewBox SVGs with no external references, gradients or
  filters, so they render identically in `QSvgRenderer` and in a browser.
- The in-use mark carries its own palette and is rendered **untinted** by
  `IconProvider::brandPixmap()`. Theme-aware variants should keep the same
  geometry and change only the fills, like `logo-wulfwall-dark.svg` does.
## Direction taken from the operator's feedback

Concepts 13-22 follow the stated preference for **a wolf plus something resembling
the wall**, in the spirit of the liked concepts 2 (monogram), 5 (wolf head),
7 (flow) and 8 (grid). They share the current mark's palette so they can be swapped
in without touching the theme:

| Token | Value |
| --- | --- |
| Deep | `#20364A` |
| Mid | `#527B98` |
| Pale | `#A8C1D2` |
| Light | `#E5EDF3` |


## Traced vector versions of the operator's mark

`Volčji grb pred kamnitim gradom (1).png` and the simplified sheet
`Poenostavljena emblema volka in gradu.png` are raster paintings: the shield and the
wolf carry a painted gradient, so no automatic trace reproduces them exactly. The files
below were traced anyway, because a shipped mark has to be vector, and the error is
measured rather than claimed.

| File | Paths | Tones | Size | Mean error vs the PNG | Pixels off by >24 |
| --- | --- | --- | --- | --- | --- |
| `logo-icon-badge.svg` | 42 | 8 | 64 kB | 7.3/255 (2.9 %) | 13.5 % |
| `logo-icon-shield.svg` | 32 | 8 | 40 kB | 6.8/255 (2.7 %) | 13.6 % |
| `logo-icon-badge-compact.svg` | 21 | 6 | 41 kB | 12.9/255 (5.1 %) | 25.8 % |
| `logo-icon-shield-compact.svg` | 14 | 6 | 23 kB | 8.4/255 (3.3 %) | 15.9 % |

Error is the mean absolute RGB difference against the source PNG, both composited on
`#0b1220`, compared at full size (the SVG rasterised with Inkscape at the PNG width).
`-svg-32.png`, `-svg-64.png` and `-svg-512.png` are renders of the same SVG, so
small-size legibility can be compared with the `-32.png` and `-64.png` raster previews.

### How these were produced

Reproducible with potrace 1.16 and Inkscape 1.4:

1. downscale the PNG to 448 px on the long side; potrace traces the noise otherwise;
2. median-3 smooth the RGB, split the opaque pixels into k equal-population luminance
   bands and take each band's mean colour as its fill;
3. for each band trace the cumulative mask (luminance at or below its threshold) with
   `potrace -s --turdsize 180 --opttolerance 1.2`, then paint the lightest and largest
   mask first and each darker mask over it, so every pixel lands in its own band;
4. rasterise the result and diff it against the source.

The compact variants use six tones, `--turdsize 400` and `--opttolerance 1.6`: fewer
paths, visibly banded where the original is a smooth gradient.

The remaining error sits in the painted gradient, not in the silhouette: banding is what
a 6-8 tone trace cannot avoid. A hand-cleaned version, or an SVG with a real
`linearGradient` on the shield body, would be smaller and smoother still; the trace is a
faithful starting point for that, not the final artwork.

**Status:** `logo-icon-badge.svg` is now the application brand mark. It was copied to
`resources/icons/logo-wulfwall-emblem.svg` and replaced the earlier hand-drawn
`logo-wulfwall.svg` / `logo-wulfwall-dark.svg` pair; the sidebar header, the window
icon and the About dialog all render it. `logo-icon-shield.svg` is installed as
`logo-wulfwall-emblem-shield.svg` as well, so switching to the bare shield is a
one-name change in `IconProvider::brandPixmap()`.
- Judged criteria, in order: legibility at 16 px, distinction from generic
  `shield + padlock` security logos, a hint of the wolf without illustration, and
  a silhouette that still reads when flattened to one colour (for favicons and
  tray icons).