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

## Platform engine libraries (V0.3.0)

- BouncyCastle bcprov-jdk18on and bcpkix-jdk18on 1.78.1,
  https://www.bouncycastle.org - MIT-style Bouncy Castle licence.
  Used for signing-key generation and certificate handling.
- apksig 8.6.1 (Android tools), https://developer.android.com/tools
  License: Apache License 2.0. Used for APK V1/V2/V3 re-signing and
  signature verification.
- Apache Commons Net 3.11.1, https://commons.apache.org/proper/commons-net/
  License: Apache License 2.0. Used for the FTP client.
- JSch 0.1.55, http://www.jcraft.com/jsch/
  License: BSD-style licence. Used for the SFTP client.
- Gson 2.11.0, https://github.com/google/gson
  License: Apache License 2.0. Used for JSON formatting/validation.
- ZXing core 3.5.3, https://github.com/zxing/zxing
  License: Apache License 2.0. Used for QR code generation.
- Shizuku API 13.1.5, https://github.com/RikkaApps/Shizuku-API
  License: Apache License 2.0. Used for optional privileged access.
- jcifs-ng 2.1.10, https://github.com/AgNO3/jcifs-ng
  License: LGPL 2.1. Used for the SMB client. The library is used
  unmodified; its complete corresponding source is available from
  the project repository above under the LGPL 2.1.
- Mozilla Rhino 1.7.15, https://mozilla.github.io/rhino/
  License: MPL 2.0. Used for the JavaScript script engine. The
  library is used unmodified; its source is available from the
  project site above under the MPL 2.0.
