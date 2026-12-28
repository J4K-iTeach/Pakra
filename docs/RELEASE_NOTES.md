<p align="center">
  <img src="https://raw.githubusercontent.com/J4K-iTeach/Pakra/main/docs/pakra-logo.png" width="120" alt="Pakra logo">
</p>

<h1 align="center">📦 Pakra V0.6.1</h1>

<p align="center"><b>The advanced Android file manager and archiver — fast, powerful, and built for real work.</b></p>

Pakra combines a clean, professional file manager with archive tools, APK and Mod Studio, binary analysis, editors, and network storage in one lightweight app. Every file format gets its own icon, every tool lives right on the file, and nothing gets in your way.

## ✨ What's New in V0.6.1

- **Hold the icon to drag** — drag starts only from the file or folder icon; holding the row opens its tools
- **Folder glitch fixes** — no more flicker, stuck highlights, stale folder loads, or double-open
- **Cleaner hold menu** — wrong drag options removed

## 🚀 Highlights

- **Open With, done right** — Pakra viewers plus your installed apps, Open as, and remembered defaults per file type
- **Drag and drop** — move or copy to folders, panes, and breadcrumbs; drag out to other apps, drop files in to import
- **Every format, every icon** — 800+ extensions with language and file-type icons, dark and light
- **Archives** — ZIP, 7z, TAR and more: browse, extract, create, test
- **APK Studio and Mod Studio** — inspect, edit, inject, clone, and re-sign your own apps
- **Editors and viewers** — code, hex, SQLite, JSON/XML, PDF, office, image, audio, and video
- **Storage everywhere** — internal, SD card, USB, FTP, SFTP, SMB, WebDAV, root, and Shizuku
- **Clean by design** — minimal drawer, floating tool panels, no clutter

## 📥 Download

Download **Pakra.apk** below and install it directly. Updates install over previous versions — your settings stay.

- **Package:** `com.j4k.pakra`
- **Requires:** Android 8.0 (API 26) or higher
- **Source code:** https://github.com/J4K-iTeach/Pakra

---

**Powered by J4K iTeach**

## 📋 Changelog

# Pakra V0.6.0

- **Open With fixed**: tapping any file works. Comprehensive MIME
  types (640+ extensions, never a wildcard for known files), an
  in-app floating Open With sheet with Pakra viewers first
  (editor, hex, image, media, PDF, SQLite, archive, APK tools,
  binary analyzer, office) and installed apps with real icons,
  launched directly with read permission. Unknown files open the
  sheet instead of a dead-end toast; editor, hex and share are
  always offered.
- **Open as**: force text, image, audio, video, PDF, archive,
  APK, binary, hex, or any installed app regardless of extension.
- **Default openers**: "Always for .ext" in the Open With sheet
  remembers your choice per extension; reset anytime in
  Settings > Reset file associations.
- **Drag and drop**: hold a selected item (or Drag in the hold
  menu) to drag files onto folder rows, the other pane,
  breadcrumb segments or empty area, with highlight, auto-scroll
  and a Move / Copy / Cancel choice. Drag out to other apps, and
  drop files from other apps into the current folder to import
  them. Folders cannot be dropped into themselves.

# Pakra V0.5.2

- Breadcrumb shows Internal Storage, never /storage/emulated/0.
- Picture zoom fixed accurately: relative zoom from fit (1x-8x),
  pinch and double-tap zoom around your fingers/tap point, pan
  clamped to image bounds, snap back to fit, no jump when a
  finger lifts, swipe next/previous only at fit zoom.

# Pakra V0.5.1

- Add storage / hold tools panel now truly floats: wraps content,
  gap on all sides, no fixed-height container.
- Drawer folder shortcuts removed (Downloads, DCIM, Pictures, Movies,
  Music, Documents) — essentials only, clean and simple.

# Pakra V0.5.0

Clean sequential systems, based on V0.4 feedback (drawer messy
with and without folders).

- **Minimal left drawer**: places + essentials only - Internal
  Storage, Add storage, saved storages, Downloads, DCIM, Pictures,
  Movies, Music, Documents, Recent, Bookmarks, Trash, Apps, then
  Settings, About, Check updates, Exit. No folders, no drawer
  search, no pins, no tool sections
- **Tools live on the files**: hold a file for its tools, wrench
  for folder tools, All tools inside the wrench panel (organized
  sections incl. Mod Studio, Packer/VirusTotal, Search history).
  Nothing became unreachable - see docs/DRAWER_MAP.md
- **Primary action first**: Install at the TOP of the APK sheet
  (Merge/Install splits for bundles), Extract first for archives,
  Analyze first for binaries, Play first for media, Open first
  otherwise. Delete/Exit last in red, duplicates removed

# Pakra V0.4.0

Mod Studio + clean drawer + icon fix, based on V0.3.0 feedback.

- **Mod Studio** for modders/ethical hackers (apps you own or have
  permission to modify): guided workflow (analyze -> find
  class/method/strings -> patch -> inject dex/.so/assets -> overlay
  mod menu -> rebuild -> re-sign -> install/test), class/method
  finder + xref, inject dex (next classesN.dex) / native .so per ABI /
  assets / any entry, exact-length string patcher across DEX and
  manifest/ARSC pools, smali hook snippet generator with registers
  explained, overlay mod-menu project generator (complete compilable
  Android project zip: floating icon, collapsible menu,
  toggles/sliders/buttons, SharedPreferences), rebuild + re-sign
  pipeline, before/after signature + anti-tamper check. Honest:
  modified APKs need re-signing, some apps detect tampering, overlay
  permission insertion into binary AXML is not faked (exact snippet +
  working routes given). No license/DRM/payment bypass tools
- **Clean left drawer**: collapsible folders in order (Pinned,
  Storage, Places, Library, APK Studio, Mod Studio, Binary / EXE,
  Tools, Network, Platform, Pakra), folder icons, animated
  expand/collapse with remembered state, drawer search, hold any row
  to pin/unpin favorites
- **File-format icons fixed**: .md/.json and 8 other logos were pure
  black and invisible on dark theme; 33 logos recolored visible on
  both themes. Extension sweep 430 -> 816, special filenames
  103 -> 163, double extensions (.tar.gz), dotfiles and
  no-extension names (Dockerfile, Makefile, LICENSE, README) all get
  a proper logo or colored badge - never blank

# Pakra V0.3.0

Huge platform upgrade based on V0.2.0 feedback.

- No three-dots button anywhere. Hold a file for its tools in a
  compact floating panel that does not cover the file list; hold the
  title or empty area for folder tools
- Termux drawer entry removed. Add storage is the setup place:
  external SD/USB, Android/data, Android/obb and any folder through
  SAF with saved drawer entries (hold to remove)
- External storage actually works: detected volumes plus SAF grants
  with browse, open, copy in/out, rename and delete
- Root actually works: real su detection, root browsing of /,
  copy out/in, root delete/info, clear status on non-rooted phones
- Terminal, root shell and live logcat viewer
- FTP, SFTP and WebDAV clients; FTP server and Wi-Fi transfer
  HTTP server; URL download manager
- AES-256-GCM vault with password encryption and optional device lock
- APK re-signing V1/V2/V3 with your keystore or a generated one,
  signature certificate details, app backup with split APKs
- PDF viewer and SQLite viewer with tables, queries and CSV export
- File diff, split/merge, JSON/XML format/minify/validate,
  image resize/compress/convert, device info
- Rich About screen: big logo, feature grid, stats, credits, links
- Complete Settings: General, Interface, File list, Editor, Archives,
  Storage, Root, Network, Security, Maintenance, About - every row
  functional and persisted
- Bigger real platform engines: BouncyCastle, apksig, Commons Net,
  JSch and Gson join Commons Compress and XZ
- PE/EXE binary analyzer: Windows executable headers, sections,
  entropy, imports, exports and strings (a compiled .exe contains no
  original source code - Pakra shows its real structure, honestly)
- ELF binary analyzer: headers, sections, symbols, imports/exports,
  entropy and strings for Linux/Android native binaries and .so files
- APK manifest (AXML) viewer: decoded binary AndroidManifest.xml -
  package, permissions, components and metadata on-device
- resources.arsc strings: extract and search compiled resource strings
- DEX analyzer: classes, methods, fields and strings inside
  classes.dex (analysis; DEX/Smali editing is on the roadmap)
- Native libraries explorer: bundled .so files per ABI with sizes
- Permissions risk report: dangerous permissions highlighted with
  plain-language risk notes
- Components explorer: activities, services, receivers and providers
- APK compare: entries added/removed/changed plus version and
  signature differences between two APKs
- Extract resources: pull resources, assets and entries out of an APK
- AAB / APKS / XAPK bundle browse for split-APK containers
- Zipalign check for APK entry alignment
- Extra toolbox: hash tool, encode/decode (Base64/hex/URL), QR
  generator, password and UUID generator, regex tester, timestamp
  converter, color converter and text statistics
- Markdown preview, font viewer, audio player with metadata info,
  and video info (resolution, codec, duration, tracks)
- Feature roadmap published in docs/FEATURE_ROADMAP.md: Done / Next /
  Later with effort and risk - true package clone, DEX/Smali editing,
  arsc/manifest editing and SMB are planned there, not faked here

Android 8.0 and above. Universal APK for all architectures.
Installs over V0.2.0 with the same permanent signing.

Powered by J4K iTeach

---

# Pakra V0.3.0 — expansion update

Same V0.3.0 release, expanded. This section supersedes the bullets
above where they conflict (DEX is no longer analysis-only, and
Shizuku/SMB/clone attempts are no longer roadmap-only).

- Shizuku support: detection, binder/permission request, privileged
  shell (uid 2000, or root when Shizuku was root-started) and a setup
  guide. Root strengthened: chmod/chown, remount info, root
  copy/move alongside browse/delete/info
- DEX tools: classes/strings/methods, smali-like signature view,
  pseudo-Java view, xref/find-usages, DEX search, repair and compare.
  String replacement is exact-length only, with checksum and
  signature fixing. Full smali instruction editing is next, not faked
- Manifest (AXML) and resources.arsc: viewer + search, string-pool
  value editing when the new value fits the existing length (modified
  copy + re-sign), arsc compare, and CSV translation export/import
- SMB client (SMB2/3 via jcifs-ng): list, download, upload, delete,
  mkdir for Windows/NAS shares
- Transfer queue: pause/resume/cancel, conflict policies and
  per-transfer progress for copies, downloads and uploads
- Media player: video/audio with playlist, seek, playback speed,
  picture-in-picture and .srt subtitles (background audio service is
  on the roadmap)
- Office/EPUB preview: DOCX/XLSX/PPTX extracted text/tables and an
  EPUB chapter reader; SVG viewer added
- Auto-updater: GitHub release check, download and install prompt
- Plugin API: intent discovery for third-party tools, documented in
  docs/PLUGINS.md. Script engine: Rhino JavaScript, sandboxed to a
  chosen folder
- Cloud (partial): Nextcloud via WebDAV and cloud link openers;
  OAuth sign-in for Drive/Dropbox/OneDrive is deferred to the roadmap.
  LAN discovery scan for local-network hosts/services
- EXE/binary analysis expanded: disassembly-lite, packer detector,
  VirusTotal hash link, PE resource extractor, DLL dependency tree,
  xrefs with risk summary and an exportable HTML report
- APK advanced tools: secret/URL finder, anti-tamper/packer scan,
  clone attempt (same-length package replacement + re-sign; may fail
  on provider authorities/signature checks — honest partial),
  resource shrinker report/remove-copy, project extract/rebuild and
  APKS/XAPK split merge
- Misc: settings export/import backup, batch rename templates with
  history, search history, translator dictionary from CSV, SHA-256
  speed test and a hide-tools setting
- Archive limits stated honestly: RAR/LZH/WIM/CAB/ISO are unsupported
  for now; native RAR extraction is on the roadmap
- New engines: jcifs-ng, Rhino, ZXing (QR generate/scan) and the
  Shizuku API join BouncyCastle, apksig, Commons Compress/Net, XZ,
  JSch and Gson
- Docs: README feature tables updated, FEATURE_ROADMAP.md corrected
  (Done / Partial / Next / Later) and docs/MT_GAP_ANALYSIS.md added —
  an honest capability comparison against MT Manager VIP, apktool
  and jadx

Android 8.0 and above. Universal APK for all architectures.
Installs over previous versions with the same permanent signing.

Powered by J4K iTeach
