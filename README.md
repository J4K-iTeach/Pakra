# Pakra

<img src="docs/pakra-logo.png" width="120" alt="Pakra logo">

Pakra is a huge, rich Android file manager, archiver and APK tool with
its own red and cream identity. Version 0.2.0.

## Features in V0.2.0

- Professional flat UI: no container/boxed/pill buttons and no sliding
  category chips. Ripple and press-spring feedback on every row.
- Animations everywhere: animated drawer and scrim, bottom sheets,
  dialogs, staggered list entrance, selection bar slide, animated
  storage-usage bars, screen transitions, thumbnail fade-in, FAB
  rotation, and a settings toggle to turn animations off.
- Rich header: tappable breadcrumb path segments, folder/file/size
  summary, and an animated storage bar for the current volume.
- Long-press any file or folder (haptic + scale) for a rich context
  menu: Open, Open with, Select, Copy, Move/Cut, Copy/Move to other
  pane, Rename, Share, Compress, Extract, Browse contents, Test
  archive, Edit, Hex view, Checksum, APK tools, Copy path, Bookmark,
  Properties and Delete to trash.
- Real thumbnails for images and videos, real APK icons from
  PackageManager, folder item counts, and automatic coding-language
  icons for all major languages (a `.py` file shows the Python logo).
- Multi-select with animated action bar: copy, move, compress, share,
  select all, invert, batch rename, properties with total size, delete.
- Built-in code editor: syntax highlighting, line numbers, find and
  replace, undo/redo, word-wrap toggle, font size, exact-filename save.
- Hex viewer/editor-lite: paged offset/hex/ASCII, jump to offset,
  text and hex-byte search, edit a byte in place.
- Image viewer: fullscreen pinch zoom, pan, swipe between folder
  images, share, and EXIF information.
- Archives: create, extract, browse and test ZIP, TAR, TAR.GZ,
  TAR.BZ2, TAR.XZ and 7Z, plus single-file GZ/BZ2/XZ, powered by
  Apache Commons Compress and XZ for Java.
- Tools suite: storage analyzer with animated category bars, duplicate
  finder (size + MD5), large-file finder, empty-folder cleaner, batch
  rename with prefix/suffix/find-replace/numbering, checksums
  (MD5/SHA-1/SHA-256/SHA-512).
- Trash with restore and permanent delete, bookmarks, history and
  recent files, all persisted.
- App manager: installed apps with real icons, extract APK, app info,
  open and uninstall.
- Dual pane: two folders side by side with copy/move between panes.
- Search screen with type filter rows and content grep search inside
  text and code files (filters live in search only, never on home).
- APK tools: package info with version, SDK levels, permissions,
  activities, services, receivers, providers and signature hash;
  browse contents; install; zip-level inject, replace or remove
  entries into a modified copy.
- Drawer storages (Root, Internal, External, Termux, Android/data,
  obb, saved FTP/SFTP/SMB/WebDAV entries), places, library and tools.
- Dark and light themes with the same layout, background file
  operations, and a real settings screen.

Network storage clients, APK re-signing and manifest/dex editors arrive
in later phases.

## Build

Android, package `com.j4k.pakra`, minSdk 26, targetSdk 35, universal APK.
Release builds are permanently signed through CI secrets; see
`docs/SIGNING.md`.

## License

MIT. Language logos are from Simple Icons (CC0 1.0), interface icons
from Material Symbols (Apache License 2.0), archive engine from Apache
Commons Compress (Apache License 2.0) and XZ for Java; see `NOTICE.md`.

Powered by J4K iTeach, Inc.
