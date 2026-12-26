# Pakra

<img src="docs/pakra-logo.png" width="120" alt="Pakra logo">

Pakra is a fast Android file manager, archiver and APK tool with its own
red and cream identity. Version 0.1.0.

## Features in V0.1.0

- Drawer with Root, Internal Storage (free/total), Termux, Add storage
  (Android/data, Android/obb, external storage, saved FTP/SFTP/SMB/WebDAV
  entries), DCIM, Downloads, Movies, Music, Pictures and Screenshots
- File browsing with all-files access, Detailed / Compact / Grid views,
  hidden-file toggle, and sorting by name, size, date or type
- Search with type chips: APK, Archive, Audio, Document, Image, Video, Code
- Automatic coding-language icons: a `.py` file shows the Python logo,
  and JavaScript, TypeScript, Java, Kotlin, C, C++, C#, Go, Rust, PHP,
  Ruby, Swift, Dart, HTML, CSS, JSON, XML, YAML, SQL, Shell, Lua, Smali,
  DEX and many more are detected by extension and special filename
- Multi-select with copy, cut, paste, rename, delete, share and properties
- Create folders and files; create and extract ZIP archives; browse
  archive contents and extract single entries
- APK tools: package info with version, SDK levels, permissions,
  activities and signature hash; browse APK contents; install; and
  zip-level inject, replace or remove entries, written to a modified
  copy so the original stays untouched
- Open files in other apps, dark and light themes with the same layout,
  compact interface, and background file operations

Network storage clients, the full editor system and re-signing arrive in
later phases.

## Build

Android, package `com.j4k.pakra`, minSdk 26, targetSdk 35, universal APK.
Release builds are permanently signed through CI secrets; see
`docs/SIGNING.md`.

## License

MIT. Language logos are from Simple Icons (CC0 1.0) and interface icons
from Material Symbols (Apache License 2.0); see `NOTICE.md`.

Powered by J4K iTeach, Inc.
