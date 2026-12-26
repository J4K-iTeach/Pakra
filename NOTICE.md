# Notices

## Language logos

- Project: Simple Icons, https://simpleicons.org
- License: CC0 1.0 Universal
- Fetched from `https://cdn.simpleicons.org/{slug}` by
  `tools/fetch_language_icons.py` and stored as Android vector
  drawables in `app/src/main/res/drawable/ic_lang_*.xml`. Path data is
  used as published; pure white fills are darkened for visibility on
  Pakra's cream icon badge. Each file carries a provenance header.
- Individual brand names and logos remain trademarks of their owners;
  they are used only to identify file types.

## Interface icons

- Project: Material Symbols, https://fonts.google.com/icons
- License: Apache License 2.0 (Google LLC)
- Fetched by `tools/fetch_material_icons.py` as official Android vector
  drawables, theme tint removed, attribution header added. Pakra tints
  them in code per theme.

## Pakra logo

The Pakra package-cube mark in `docs/pakra-logo.png` is the project's
own artwork.

## Archive engine libraries

- Apache Commons Compress 1.25.0, https://commons.apache.org/proper/commons-compress/
  License: Apache License 2.0. Used for TAR, 7Z, BZIP2 and GZIP archives.
- XZ for Java 1.9 (org.tukaani:xz), https://tukaani.org/xz/java.html
  License: public domain / 0BSD as published by the project. Used for
  XZ and TAR.XZ archives.
