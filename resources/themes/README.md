# Themes

The Wulfwall stylesheet is **generated at runtime** from the design tokens in
`src/frontends/gui/Theme.cpp` (see `docs/GUI_DESIGN.md`).

There are no `.qss` files here on purpose: a static stylesheet would have to be
edited in two places whenever a colour changes, and it could not implement the
density switch (compact versus comfortable spacing) or the System theme, which
follows the platform palette.

The `resources/CMakeLists.txt` glob still picks up `themes/*.qss` and
`themes/*.json`, so an optional external theme can be added later without
changing the build: drop a file here and it becomes available under
`:/wulfwall/themes/`.

## Adding a colour

1. Add the token to `ThemeTokens` in `gui/Theme.h`.
2. Fill it in both palettes in `Theme.cpp` (`fillDark` and `fillLight`).
3. Reference it from the stylesheet template as `%%tokenName%%` and add the
   substitution in `ThemeManager::apply`.
4. Use `theme.tokens().tokenName` from custom painting code (delegates, the
   topology scene) so painted content cannot drift from the stylesheet.
