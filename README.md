<div align="center">

<img src="docs/pakra-logo.png" width="160" alt="Pakra logo">

# Pakra

### File manager · Archiver · APK & binary analysis platform for Android

**Hold any file. Every tool is there. No three-dots button anywhere.**

[![Version](https://img.shields.io/badge/version-0.6.5-DC2626?style=for-the-badge)](https://github.com/J4K-iTeach/Pakra/releases/tag/pakra-latest)
[![Android](https://img.shields.io/badge/Android-8.0%2B-3DDC84?style=for-the-badge&logo=android&logoColor=white)](https://github.com/J4K-iTeach/Pakra/releases/tag/pakra-latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue?style=for-the-badge)](LICENSE)
[![Release](https://img.shields.io/github/v/release/J4K-iTeach/Pakra?label=release&style=for-the-badge&color=7C2D12)](https://github.com/J4K-iTeach/Pakra/releases/tag/pakra-latest)
[![Downloads](https://img.shields.io/github/downloads/J4K-iTeach/Pakra/total?style=for-the-badge&color=0F766E)](https://github.com/J4K-iTeach/Pakra/releases/tag/pakra-latest)

[![Package](https://img.shields.io/badge/package-com.j4k.pakra-darkred?style=flat-square)](https://github.com/J4K-iTeach/Pakra)
[![minSdk](https://img.shields.io/badge/minSdk-26-orange?style=flat-square)](https://github.com/J4K-iTeach/Pakra)
[![Universal APK](https://img.shields.io/badge/APK-universal-purple?style=flat-square)](https://github.com/J4K-iTeach/Pakra/releases/tag/pakra-latest)
[![Stars](https://img.shields.io/github/stars/J4K-iTeach/Pakra?style=flat-square&color=F59E0B)](https://github.com/J4K-iTeach/Pakra)

<br>

[![Download Pakra APK](https://img.shields.io/badge/%E2%AC%87%20DOWNLOAD%20PAKRA%20V0.6.5%20APK-DC2626?style=for-the-badge&logo=android&logoColor=white)](https://github.com/J4K-iTeach/Pakra/releases/tag/pakra-latest)

**[⬇ Download the latest Pakra APK](https://github.com/J4K-iTeach/Pakra/releases/tag/pakra-latest)** · Android 8.0+ · Universal APK for all architectures · Installs over previous versions (same permanent signing)

</div>

---

## What is Pakra?

Pakra is a huge, structured Android platform in one app: a professional
file manager and archiver, an APK inspector/injector/re-signer, a
PE/EXE + ELF binary analyzer, a terminal with root shell and logcat,
network clients and servers (FTP, SFTP, WebDAV, SMB), root and
Shizuku privileged access, a media player, office/EPUB preview, an
AES-256-GCM vault, plugins and sandboxed scripts, and a deep toolbox
of editors, viewers and utilities. It has its own red and cream
identity, a flat UI with **no container/boxed/pill buttons, no sliding
category chips, and no three-dots button anywhere** — you **hold a file**
and a compact floating tools panel opens (at most 45% of the screen,
your files stay visible behind it). Hold the title or empty area for
folder tools.

> **Honest by design.** Pakra analyzes what is really inside a file. A
> compiled `.exe` does not contain its original source code, so Pakra
> shows headers, sections, imports, exports, entropy and strings — it
> does not pretend to recover source. Some tools are real but
> deliberately partial, and say so in the app: DEX string replacement
> is exact-length only, manifest/ARSC value edits must fit the
> existing string pool, and the clone tool is a same-length package
> replacement attempt that may fail on apps with provider authorities
> or signature checks. Full smali instruction editing, a true clone
> binary rewrite and jadx-grade decompilation are listed in the
> [Feature Roadmap](docs/FEATURE_ROADMAP.md) and the
> [MT Gap Analysis](docs/MT_GAP_ANALYSIS.md), never faked in the app.

---

## Features

### 📁 File Manager & Storage

| Icon | Feature | Details |
| :---: | --- | --- |
| <img src="https://cdn.simpleicons.org/materialdesign/DC2626" width="20" alt="Flat UI"> | **Flat, hold-first UI** | No three-dots button anywhere, no boxed/pill buttons, no sliding chips. Hold any file for the compact floating tools panel (≤45% height, files visible behind it); hold title/empty area for folder tools |
| <img src="https://cdn.simpleicons.org/lucide/F59E0B" width="20" alt="Animations"> | **Animations everywhere** | Animated drawer and scrim, floating tools panel, dialogs, staggered list entrance, selection-bar slide, animated storage bars, screen transitions, thumbnail fade-in |
| <img src="https://cdn.simpleicons.org/files/EF4444" width="20" alt="Files"> | **Rich file list** | Tappable breadcrumb, folder/file/size summary, animated storage bar, real thumbnails, APK icons, folder counts, detailed/compact/grid views and sorting |
| <img src="https://cdn.simpleicons.org/tmux/1BB91F" width="20" alt="Dual pane"> | **Dual pane & multi-select** | Two-pane browsing with copy/move between panes, multi-select action bar, background file operations everywhere |
| <img src="https://cdn.simpleicons.org/materialdesignicons/EF4444" width="20" alt="Open With"> | **Open With & Open as** | Every file opens: 640+ MIME types, floating Open With sheet with Pakra viewers first plus installed apps (real icons, direct launch), Open as text/image/audio/video/PDF/archive/APK/binary, and remembered default openers per extension (reset in Settings) |
| <img src="https://cdn.simpleicons.org/materialdesignicons/2196F3" width="20" alt="Drag and drop"> | **Drag and drop** | Hold a file or folder icon to drag it (whole selection if selected) onto folders, the other pane or breadcrumb (highlight, auto-scroll, Move/Copy choice), drag out to other apps, and drop files from other apps to import them. Holding row text opens tools, never drags |
| <img src="https://cdn.simpleicons.org/joplin/1073C3" width="20" alt="Trash and bookmarks"> | **Trash, bookmarks, history** | Trash with restore and auto-clean, bookmarks, browsing history and recent files |
| <img src="https://cdn.simpleicons.org/elasticsearch/005571" width="20" alt="Grep search"> | **Grep content search** | Search inside file contents, plus name search with type awareness and saved search history |
| <img src="https://cdn.simpleicons.org/android/3DDC84" width="20" alt="Android internal storage"> | **Internal storage** | Full internal storage browsing with all-files access |
| <img src="https://cdn.simpleicons.org/nextcloud/0082C9" width="20" alt="SAF external storage"> | **External & SAF storage** | Detected SD/USB volumes plus Storage Access Framework grants for external storage, `Android/data`, `Android/obb` and any folder — saved in the drawer (hold to remove), with browse, open, copy in/out, rename and delete |
| <img src="https://cdn.simpleicons.org/kalilinux/557C94" width="20" alt="Root storage"> | **Root storage** | Real `su` detection (`su -c id`), root browsing of `/`, copy/move out/in, root delete, chmod/chown, remount info and detailed file info. Non-rooted phones get a clear status and setup explanation |
| <img src="https://cdn.simpleicons.org/magisk/00AF9C" width="20" alt="Shizuku"> | **Shizuku support** | Shizuku detection, binder and permission request, privileged shell (uid 2000, or root when Shizuku itself was root-started) and a step-by-step setup guide — elevated access without full root |
| <img src="https://cdn.simpleicons.org/syncthing/0891D1" width="20" alt="Transfer queue"> | **Transfer queue** | Queued copies and moves with pause/resume/cancel, per-transfer progress and conflict policies (skip, replace, rename) |
| <img src="https://cdn.simpleicons.org/fdroid/1976D2" width="20" alt="Add storage"> | **Add storage setup** | One setup place: external, `Android/data`, `Android/obb`, any folder, root, Shizuku, FTP, SFTP, WebDAV and SMB — no dead drawer entries |
| <img src="https://cdn.simpleicons.org/materialdesignicons/2196F3" width="20" alt="Settings"> | <img src="https://cdn.simpleicons.org/files/EF4444" width="20" alt="Drawer folders"> | **Minimal clean drawer** | Essentials only (Internal Storage, Add storage, Recent, Bookmarks, Trash, Apps, Settings, About, Check updates, Exit) — no folder shortcuts. Tools live on the files: hold a file, the wrench folder-tools panel, and All tools inside it |
| **Complete Settings** | General, Interface, File list, Editor, Archives, Storage, Root, Network, Security, Maintenance and About — every row functional and persisted, including a hide-tools option and settings export/import backup |
| <img src="https://cdn.simpleicons.org/notion/000000" width="20" alt="About"> | **Rich About screen** | Big logo, feature grid, stats, credits and links — no plain-text About page |
| <img src="https://cdn.simpleicons.org/obsidian/7C3AED" width="20" alt="Themes"> | **Dark & light themes** | Same layout in both themes, only colors change |

### 🌐 Network & Terminal

| Icon | Feature | Details |
| :---: | --- | --- |
| <img src="https://cdn.simpleicons.org/filezilla/BF0000" width="20" alt="FTP client"> | **FTP client** | Browse, download and upload on FTP servers |
| <img src="https://cdn.simpleicons.org/gnubash/4EAA25" width="20" alt="SFTP client"> | **SFTP client** | Secure shell file transfer: browse, download, upload |
| <img src="https://cdn.simpleicons.org/owncloud/041E42" width="20" alt="WebDAV client"> | **WebDAV client** | Browse, download and upload on WebDAV servers |
| <img src="https://cdn.simpleicons.org/rclone/3F79AD" width="20" alt="SMB client"> | **SMB client** | SMB2/3 via jcifs-ng: browse Windows/NAS shares, download, upload, delete and create folders |
| <img src="https://cdn.simpleicons.org/nextcloud/0082C9" width="20" alt="Nextcloud and cloud"> | **Nextcloud & cloud links** | Nextcloud through WebDAV, plus cloud link openers for shared links. Honest limit: OAuth sign-in for Google Drive/Dropbox/OneDrive is deferred to the roadmap |
| <img src="https://cdn.simpleicons.org/wireshark/1679A7" width="20" alt="LAN discovery"> | **LAN discovery** | Scan your local network and discover reachable hosts and services |
| <img src="https://cdn.simpleicons.org/apache/D22128" width="20" alt="FTP server"> | **FTP server** | Serve your phone's files over FTP on your network |
| <img src="https://cdn.simpleicons.org/localsend/00BFA5" width="20" alt="Wi-Fi transfer"> | **Wi-Fi transfer server** | HTTP server — browse, download and upload from any browser on the same network |
| <img src="https://cdn.simpleicons.org/curl/073551" width="20" alt="Download manager"> | **Download manager** | URL downloads with progress, saved where you choose |
| <img src="https://cdn.simpleicons.org/alacritty/F46D01" width="20" alt="Terminal"> | **Terminal** | Persistent shell with command history and quick commands |
| <img src="https://cdn.simpleicons.org/linux/FCC624" width="20" alt="Root shell"> | **Root shell** | Full `su` shell when the device is rooted |
| <img src="https://cdn.simpleicons.org/wireshark/1679A7" width="20" alt="Logcat"> | **Logcat viewer** | Live logcat stream with filtering |
| <img src="https://cdn.simpleicons.org/rclone/3F79AD" width="20" alt="Network storages"> | **Network clients** | FTP, SFTP, WebDAV and SMB from Add storage / All tools, with the last host remembered |

### 📦 APK & Binary Analysis

| Icon | Feature | Details |
| :---: | --- | --- |
| <img src="https://cdn.simpleicons.org/android/3DDC84" width="20" alt="APK info"> | **APK info** | Package, version, SDK levels, size, label and icon at a glance |
| <img src="https://cdn.simpleicons.org/files/7C2D12" width="20" alt="APK browse and inject"> | **APK browse & inject** | Browse APK contents; inject, replace or remove entries |
| <img src="https://cdn.simpleicons.org/openssl/721412" width="20" alt="APK re-signing"> | **Re-sign V1 / V2 / V3** | Re-sign APKs with your own keystore or a generated RSA-2048 keystore |
| <img src="https://cdn.simpleicons.org/letsencrypt/003A70" width="20" alt="Signature viewer"> | **Signature viewer** | Signing certificate details, fingerprints and validity |
| <img src="https://cdn.simpleicons.org/xml/005FAD" width="20" alt="Manifest AXML editor"> | **Manifest (AXML) viewer & editor** | Decoded binary `AndroidManifest.xml`: package, permissions, components and metadata. String-pool values can be edited when the new value fits the existing length; Pakra writes a modified copy and re-signs it |
| <img src="https://cdn.simpleicons.org/elasticsearch/005571" width="20" alt="Manifest and ARSC search"> | **Manifest & ARSC search/compare** | Search inside the decoded manifest and `resources.arsc`, and compare the ARSC of two APKs |
| <img src="https://cdn.simpleicons.org/json/000000" width="20" alt="resources.arsc editor"> | **resources.arsc viewer & editor** | View and search compiled resource strings, edit values that fit the existing string pool, and export/import translations as CSV for localization work |
| <img src="https://cdn.simpleicons.org/openjdk/ED8B00" width="20" alt="DEX analyzer"> | **DEX analyzer & editor (partial)** | Classes, strings and methods, smali-like signature view, pseudo-Java view, xref / find-usages and DEX search. String replacement is exact-length only, with checksum and signature fixing; plus DEX repair and DEX compare. Full smali instruction editing is on the roadmap |
| <img src="https://cdn.simpleicons.org/cplusplus/00599C" width="20" alt="Native libraries"> | **Native libraries** | List bundled `.so` libraries per ABI with sizes |
| <img src="https://cdn.simpleicons.org/bitwarden/175DDC" width="20" alt="Permissions risk"> | **Permissions risk report** | Dangerous permissions highlighted with plain-language risk notes |
| <img src="https://cdn.simpleicons.org/materialdesign/00897B" width="20" alt="Components"> | **Components explorer** | Activities, services, receivers and providers declared by the app |
| <img src="https://cdn.simpleicons.org/git/F05032" width="20" alt="APK compare"> | **APK compare** | Diff two APKs: entries added/removed/changed, version and signature changes |
| <img src="https://cdn.simpleicons.org/7zip/000000" width="20" alt="Extract resources"> | **Extract resources** | Pull resources, assets and entries out of an APK to storage |
| <img src="https://cdn.simpleicons.org/googleplay/414141" width="20" alt="App bundles"> | **AAB / APKS / XAPK bundles** | Browse Android App Bundles and split-APK containers, and merge APKS/XAPK splits into a single installable APK |
| <img src="https://cdn.simpleicons.org/bitwarden/175DDC" width="20" alt="Secret and URL finder"> | **Secret & URL finder** | Scan an APK for hardcoded URLs, API keys, tokens and other secrets before you trust or share it |
| <img src="https://cdn.simpleicons.org/gnuprivacyguard/0093DD" width="20" alt="Anti-tamper and packer scan"> | **Anti-tamper / packer scan** | Detect packers, protectors and anti-tamper checks inside an APK |
| <img src="https://cdn.simpleicons.org/android/3DDC84" width="20" alt="Clone attempt"> | **Clone attempt (partial)** | Same-length package-name replacement plus re-sign, to try installing a second copy side by side. Honest limit: it may fail on apps with provider authorities or signature checks — a true binary-rewrite clone is on the roadmap |
| <img src="https://cdn.simpleicons.org/7zip/000000" width="20" alt="Resource shrinker"> | **Resource shrinker** | Report oversized/unused resources and write a shrunk copy with selected resources removed |
| <img src="https://cdn.simpleicons.org/gradle/02303A" width="20" alt="Project extract and rebuild"> | **Project extract & rebuild** | Extract an APK into a project folder, edit its files, then rebuild and re-sign it |
| <img src="https://cdn.simpleicons.org/gradle/02303A" width="20" alt="Zipalign check"> | **Zipalign check** | Verify APK entry alignment for install performance |
| <img src="https://cdn.simpleicons.org/fdroid/1976D2" width="20" alt="App manager"> | **App manager & backup** | Installed apps with extract, backup (base + splits), signature details, open and uninstall |
| <img src="https://cdn.simpleicons.org/dotnet/512BD4" width="20" alt="PE EXE analyzer"> | **PE / EXE analyzer** | Windows executable headers, sections, entropy, imports, exports and strings. Honest limit: a compiled `.exe` contains no original source code to recover |
| <img src="https://cdn.simpleicons.org/linux/333333" width="20" alt="ELF analyzer"> | **ELF analyzer** | Linux/Android native binary headers, sections, symbols, imports/exports, entropy and strings |
| <img src="https://cdn.simpleicons.org/hashcat/000000" width="20" alt="Entropy and strings"> | **Entropy & strings** | Packed/encrypted-section detection by entropy, plus printable-string extraction from any binary |
| <img src="https://cdn.simpleicons.org/dotnet/512BD4" width="20" alt="Disassembly lite"> | **Disassembly-lite & xrefs** | Lightweight disassembly view with cross-references and a risk summary for EXE/DLL/ELF binaries |
| <img src="https://cdn.simpleicons.org/bitwarden/175DDC" width="20" alt="Packer detector"> | **Packer detector** | Identify known packers/protectors and high-entropy packed sections |
| <img src="https://cdn.simpleicons.org/virustotal/394EFF" width="20" alt="VirusTotal hash lookup"> | **VirusTotal hash lookup** | Compute the file hash and open its VirusTotal report in one tap |
| <img src="https://cdn.simpleicons.org/files/7C2D12" width="20" alt="PE resource extractor"> | **PE resource extractor** | Extract icons, dialogs, strings and other resources embedded in a PE file |
| <img src="https://cdn.simpleicons.org/git/F05032" width="20" alt="DLL dependency tree"> | **DLL dependency tree** | See which DLLs an executable depends on, as a tree |
| <img src="https://cdn.simpleicons.org/markdown/000000" width="20" alt="Binary HTML report"> | **Binary HTML report** | Export a shareable HTML analysis report for an EXE/DLL/ELF file |

### 🕹️ Mod Studio

Built for modders and ethical hackers working on apps they own or have
permission to modify. Modified APKs must be re-signed, and some apps
detect tampering — Pakra says so plainly and never fakes a result.
No license, DRM or payment bypass tools.

| Icon | Feature | Details |
| :---: | --- | --- |
| <img src="https://cdn.simpleicons.org/android/3DDC84" width="20" alt="Mod workflow"> | **Guided modding workflow** | Analyze APK → find target class/method/strings → patch → inject dex/.so/assets → add overlay mod menu → rebuild → re-sign → install/test, explained step by step in the app |
| <img src="https://cdn.simpleicons.org/elasticsearch/005571" width="20" alt="Class finder"> | **Class / method finder + xref** | DEX search and cross-references to locate the exact class and method to hook |
| <img src="https://cdn.simpleicons.org/files/7C2D12" width="20" alt="Inject"> | **Inject dex / .so / assets / any file** | Next `classesN.dex` naming, `lib/<abi>/` native injection with ELF check, `assets/` injection, arbitrary entry injection into a modified copy (old signatures stripped) |
| <img src="https://cdn.simpleicons.org/xml/005FAD" width="20" alt="String patcher"> | **String patcher** | Exact-length string replacement across DEX + manifest/ARSC pools with per-entry report |
| <img src="https://cdn.simpleicons.org/openjdk/ED8B00" width="20" alt="Smali hook"> | **Smali hook snippet generator** | entry-log / return-true / return-false / return-int / call-static templates with registers explained |
| <img src="https://cdn.simpleicons.org/android/3DDC84" width="20" alt="Mod menu template"> | **Overlay mod-menu project generator** | Complete compilable Android project zip: floating draggable icon, collapsible menu, toggles/sliders/buttons, SharedPreferences, feature config you edit |
| <img src="https://cdn.simpleicons.org/openssl/721412" width="20" alt="Rebuild resign"> | **Rebuild + re-sign pipeline** | One flow: verify, generate keystore, V1/V2/V3 sign, before/after signature + anti-tamper check |
| <img src="https://cdn.simpleicons.org/bitwarden/175DDC" width="20" alt="Overlay permission"> | **Overlay permission check** | Reports `SYSTEM_ALERT_WINDOW` status honestly; binary-AXML insertion is not faked — Pakra gives the exact manifest snippet and working routes |

### 🗜️ Archives

| Icon | Feature | Details |
| :---: | --- | --- |
| <img src="https://cdn.simpleicons.org/7zip/000000" width="20" alt="7Z archives"> | **7Z** | Create, extract, browse and test 7-Zip archives |
| <img src="https://cdn.simpleicons.org/files/B45309" width="20" alt="ZIP archives"> | **ZIP** | Create, extract, browse and test ZIP archives |
| <img src="https://cdn.simpleicons.org/gnu/A42E2B" width="20" alt="TAR archives"> | **TAR family** | TAR, TAR.GZ, TAR.BZ2 and TAR.XZ create/extract/browse/test |
| <img src="https://cdn.simpleicons.org/apache/D22128" width="20" alt="Single-file compression"> | **GZ / BZ2 / XZ** | Single-file compression and decompression |
| <img src="https://cdn.simpleicons.org/obsidian/7C3AED" width="20" alt="Archive settings"> | **Archive settings** | Default format and compression level, remembered |
| <img src="https://cdn.simpleicons.org/borgbackup/00DD00" width="20" alt="Archive test"> | **Archive test & browse** | Verify integrity and browse contents before extracting |
| <img src="https://cdn.simpleicons.org/7zip/000000" width="20" alt="Unsupported archive formats"> | **Honest archive limits** | RAR, LZH, WIM, CAB and ISO are **not supported yet** — Pakra says so instead of failing silently. Native RAR extraction is on the roadmap |

### ✏️ Editors & Viewers

| Icon | Feature | Details |
| :---: | --- | --- |
| <img src="https://cdn.simpleicons.org/vscodium/2F80ED" width="20" alt="Code editor"> | **Code editor** | Syntax highlighting, line numbers, find/replace, undo/redo |
| <img src="https://cdn.simpleicons.org/neovim/57A143" width="20" alt="Hex editor"> | **Hex editor** | Byte-level view and edit for any file |
| <img src="https://cdn.simpleicons.org/gimp/5C5543" width="20" alt="Image viewer"> | **Image viewer** | Zoomable viewer with EXIF metadata |
| <img src="https://cdn.simpleicons.org/libreoffice/18A303" width="20" alt="PDF viewer"> | **PDF viewer** | Built-in PDF reading, no external app needed |
| <img src="https://cdn.simpleicons.org/sqlite/003B57" width="20" alt="SQLite viewer"> | **SQLite viewer** | Table browser, custom SELECT queries and CSV export |
| <img src="https://cdn.simpleicons.org/json/000000" width="20" alt="JSON tools"> | **JSON tools** | Format, minify and validate JSON |
| <img src="https://cdn.simpleicons.org/xml/005FAD" width="20" alt="XML tools"> | **XML tools** | Format, minify and validate XML |
| <img src="https://cdn.simpleicons.org/markdown/000000" width="20" alt="Markdown preview"> | **Markdown preview** | Rendered preview of `.md` files |
| <img src="https://cdn.simpleicons.org/googlefonts/4285F4" width="20" alt="Font viewer"> | **Font viewer** | Preview TTF/OTF fonts with sample text and glyphs |
| <img src="https://cdn.simpleicons.org/kodi/17B2E7" width="20" alt="Media player"> | **Media player** | Video and audio playback with playlist, seek, playback speed, picture-in-picture and `.srt` subtitles, plus metadata (title, artist, bitrate, duration). Background audio service is on the roadmap |
| <img src="https://cdn.simpleicons.org/mpv/691F69" width="20" alt="Video info"> | **Video info** | Resolution, codec, duration and track details for video files |
| <img src="https://cdn.simpleicons.org/libreofficewriter/18A303" width="20" alt="Office documents"> | **Office preview (partial)** | Read DOCX, XLSX and PPTX documents as extracted text/tables on-device — content preview, not pixel-perfect office rendering |
| <img src="https://cdn.simpleicons.org/markdown/000000" width="20" alt="EPUB reader"> | **EPUB reader** | Open EPUB books and read them chapter by chapter |
| <img src="https://cdn.simpleicons.org/figma/F24E1E" width="20" alt="SVG viewer"> | **SVG viewer** | View scalable vector graphics directly in Pakra |
| <img src="https://cdn.simpleicons.org/ffmpeg/007808" width="20" alt="Image convert"> | **Image resize / convert** | Resize, compress and convert images between formats |

### 🧰 Power Tools & Vault

| Icon | Feature | Details |
| :---: | --- | --- |
| <img src="https://cdn.simpleicons.org/cryptomator/49B942" width="20" alt="AES vault"> | **AES-256-GCM vault** | File encryption with PBKDF2 passwords and optional device-lock gate |
| <img src="https://cdn.simpleicons.org/hashcat/000000" width="20" alt="Hash tool"> | **Hash tool** | MD5, SHA-1, SHA-256 and SHA-512 for any file or text |
| <img src="https://cdn.simpleicons.org/gnuprivacyguard/0093DD" width="20" alt="Encode decode"> | **Encode / decode** | Base64, hex, URL and related encodings both ways |
| <img src="https://cdn.simpleicons.org/simpleicons/111111" width="20" alt="QR generator"> | **QR generator** | Turn text, links and Wi-Fi details into QR codes with ZXing |
| <img src="https://cdn.simpleicons.org/keepassxc/6CAC4D" width="20" alt="Password generator"> | **Password & UUID generator** | Strong passwords and UUIDs, generated on-device |
| <img src="https://cdn.simpleicons.org/javascript/F7DF1E" width="20" alt="Regex tester"> | **Regex tester** | Test regular expressions against sample text with match highlighting |
| <img src="https://cdn.simpleicons.org/googlecalendar/4285F4" width="20" alt="Timestamp converter"> | **Timestamp converter** | Unix epoch ⇄ human date/time, both directions |
| <img src="https://cdn.simpleicons.org/figma/F24E1E" width="20" alt="Color converter"> | **Color converter** | HEX, RGB, HSL and HSV conversion with preview |
| <img src="https://cdn.simpleicons.org/joplin/1073C3" width="20" alt="Text stats"> | **Text statistics** | Words, characters, lines and reading-time for any text |
| <img src="https://cdn.simpleicons.org/elasticsearch/005571" width="20" alt="Storage analyzer"> | **Storage analyzer** | See what is eating your storage, by folder and type |
| <img src="https://cdn.simpleicons.org/syncthing/0891D1" width="20" alt="Duplicate finder"> | **Duplicate finder** | Find identical files wasting space |
| <img src="https://cdn.simpleicons.org/files/DC2626" width="20" alt="Large files and empty folders"> | **Large files & empty folders** | Hunt the biggest files and clean empty directories |
| <img src="https://cdn.simpleicons.org/prettier/F7B93E" width="20" alt="Batch rename"> | **Batch rename** | Rename many files with templates, patterns, numbering and find/replace, with rename history |
| <img src="https://cdn.simpleicons.org/openssl/721412" width="20" alt="Checksums"> | **Checksums** | Verify file integrity against known hashes |
| <img src="https://cdn.simpleicons.org/git/F05032" width="20" alt="File diff"> | **File diff** | Line-by-line difference between two text files |
| <img src="https://cdn.simpleicons.org/7zip/000000" width="20" alt="Split and merge"> | **Split / merge** | Split big files into parts and merge them back |
| <img src="https://cdn.simpleicons.org/samsung/1428A0" width="20" alt="Device info"> | **Device info** | Hardware, Android version, storage, memory and display details |
| <img src="https://cdn.simpleicons.org/googletranslate/4285F4" width="20" alt="Translator dictionary"> | **Translator dictionary** | Offline dictionary from CSV files — bring your own word lists, no network needed |
| <img src="https://cdn.simpleicons.org/hashcat/000000" width="20" alt="SHA256 speed test"> | **SHA-256 speed test** | Benchmark hashing speed on your device |

### 🧩 Platform, Plugins & Updates

| Icon | Feature | Details |
| :---: | --- | --- |
| <img src="https://cdn.simpleicons.org/github/181717" width="20" alt="Auto-updater"> | **Auto-updater** | Check GitHub Releases for a newer Pakra, download it and start the install — never a silent install |
| <img src="https://cdn.simpleicons.org/androidstudio/3DDC84" width="20" alt="Plugin API"> | **Plugin API** | Other apps can offer Pakra tools through intent discovery; see [docs/PLUGINS.md](docs/PLUGINS.md) for the plugin contract |
| <img src="https://cdn.simpleicons.org/mozilla/000000" width="20" alt="Script engine"> | **Script engine (Rhino)** | Run JavaScript automations with the Rhino engine, sandboxed to the folder you choose |
| <img src="https://cdn.simpleicons.org/nextcloud/0082C9" width="20" alt="Cloud storage"> | **Cloud (partial)** | Nextcloud via WebDAV and cloud link openers today; OAuth cloud sign-in (Drive/Dropbox/OneDrive) is on the roadmap |
| <img src="https://cdn.simpleicons.org/joplin/1073C3" width="20" alt="Settings backup"> | **Settings backup** | Export and import your Pakra settings, so a new phone or reinstall keeps your setup |

---

## 🎨 Automatic Coding-Language Icons

Every coding file shows its real language logo automatically — `.py`
shows Python, `.kt` shows Kotlin, `.rs` shows Rust — across more than
800 detected extensions and 160+ special filenames, with real logos for the languages below and
more.

<div align="center">

<img src="https://cdn.simpleicons.org/python/3776AB" width="32" alt="Python" title="Python">
<img src="https://cdn.simpleicons.org/javascript/F7DF1E" width="32" alt="JavaScript" title="JavaScript">
<img src="https://cdn.simpleicons.org/typescript/3178C6" width="32" alt="TypeScript" title="TypeScript">
<img src="https://cdn.simpleicons.org/openjdk/ED8B00" width="32" alt="Java" title="Java">
<img src="https://cdn.simpleicons.org/kotlin/7F52FF" width="32" alt="Kotlin" title="Kotlin">
<img src="https://cdn.simpleicons.org/c/A8B9CC" width="32" alt="C" title="C">
<img src="https://cdn.simpleicons.org/cplusplus/00599C" width="32" alt="C++" title="C++">
<img src="https://cdn.simpleicons.org/dotnet/512BD4" width="32" alt="C# / .NET" title="C# / .NET">
<img src="https://cdn.simpleicons.org/go/00ADD8" width="32" alt="Go" title="Go">
<img src="https://cdn.simpleicons.org/rust/000000" width="32" alt="Rust" title="Rust">
<img src="https://cdn.simpleicons.org/php/777BB4" width="32" alt="PHP" title="PHP">
<img src="https://cdn.simpleicons.org/ruby/CC342D" width="32" alt="Ruby" title="Ruby">
<img src="https://cdn.simpleicons.org/swift/F05138" width="32" alt="Swift" title="Swift">
<img src="https://cdn.simpleicons.org/dart/0175C2" width="32" alt="Dart" title="Dart">
<img src="https://cdn.simpleicons.org/flutter/02569B" width="32" alt="Flutter" title="Flutter">
<img src="https://cdn.simpleicons.org/html5/E34F26" width="32" alt="HTML5" title="HTML5">
<img src="https://cdn.simpleicons.org/css/1572B6" width="32" alt="CSS" title="CSS">
<img src="https://cdn.simpleicons.org/lua/2C2D72" width="32" alt="Lua" title="Lua">
<img src="https://cdn.simpleicons.org/perl/39457E" width="32" alt="Perl" title="Perl">
<img src="https://cdn.simpleicons.org/r/276DC3" width="32" alt="R" title="R">
<img src="https://cdn.simpleicons.org/scala/DC322F" width="32" alt="Scala" title="Scala">
<img src="https://cdn.simpleicons.org/haskell/5D4F85" width="32" alt="Haskell" title="Haskell">
<img src="https://cdn.simpleicons.org/elixir/4B275F" width="32" alt="Elixir" title="Elixir">
<img src="https://cdn.simpleicons.org/zig/F7A41D" width="32" alt="Zig" title="Zig">
<img src="https://cdn.simpleicons.org/nim/FFE953" width="32" alt="Nim" title="Nim">
<img src="https://cdn.simpleicons.org/crystal/000000" width="32" alt="Crystal" title="Crystal">
<img src="https://cdn.simpleicons.org/julia/9558B2" width="32" alt="Julia" title="Julia">
<img src="https://cdn.simpleicons.org/fortran/734F96" width="32" alt="Fortran" title="Fortran">
<img src="https://cdn.simpleicons.org/solidity/363636" width="32" alt="Solidity" title="Solidity">
<img src="https://cdn.simpleicons.org/assemblyscript/007ACC" width="32" alt="AssemblyScript" title="AssemblyScript">
<img src="https://cdn.simpleicons.org/fsharp/378BBA" width="32" alt="F#" title="F#">
<img src="https://cdn.simpleicons.org/nodedotjs/5FA04E" width="32" alt="Node.js" title="Node.js">
<img src="https://cdn.simpleicons.org/gnubash/4EAA25" width="32" alt="Bash" title="Bash">
<img src="https://cdn.simpleicons.org/zsh/F15A24" width="32" alt="Zsh" title="Zsh">
<img src="https://cdn.simpleicons.org/fishshell/34C534" width="32" alt="Fish" title="Fish">
<img src="https://cdn.simpleicons.org/markdown/000000" width="32" alt="Markdown" title="Markdown">
<img src="https://cdn.simpleicons.org/json/000000" width="32" alt="JSON" title="JSON">
<img src="https://cdn.simpleicons.org/xml/005FAD" width="32" alt="XML" title="XML">
<img src="https://cdn.simpleicons.org/yaml/CB171E" width="32" alt="YAML" title="YAML">
<img src="https://cdn.simpleicons.org/toml/9C4221" width="32" alt="TOML" title="TOML">
<img src="https://cdn.simpleicons.org/sqlite/003B57" width="32" alt="SQLite" title="SQLite">
<img src="https://cdn.simpleicons.org/react/61DAFB" width="32" alt="React" title="React">
<img src="https://cdn.simpleicons.org/vuedotjs/4FC08D" width="32" alt="Vue" title="Vue">
<img src="https://cdn.simpleicons.org/angular/DD0031" width="32" alt="Angular" title="Angular">
<img src="https://cdn.simpleicons.org/svelte/FF3E00" width="32" alt="Svelte" title="Svelte">

</div>

---

## 🛠️ Tech Stack

<div align="center">

<img src="https://skillicons.dev/icons?i=androidstudio,java,kotlin,gradle,github,linux,bash,python,js,ts,html,css,md,json,xml,sqlite,git,vscode,idea" alt="Tech stack icons">

</div>

| Icon | Technology | Used for |
| :---: | --- | --- |
| <img src="https://cdn.simpleicons.org/android/3DDC84" width="20" alt="Android"> | **Android** (minSdk 26, targetSdk 35) | Platform, Storage Access Framework, all-files access |
| <img src="https://cdn.simpleicons.org/openjdk/ED8B00" width="20" alt="Java"> | **Java** | App implementation (`com.j4k.pakra`) |
| <img src="https://cdn.simpleicons.org/gradle/02303A" width="20" alt="Gradle"> | **Gradle** | Build system, universal APK |
| <img src="https://cdn.simpleicons.org/githubactions/2088FF" width="20" alt="GitHub Actions"> | **GitHub Actions** | CI builds and permanently-signed releases |
| <img src="https://cdn.simpleicons.org/apache/D22128" width="20" alt="Apache Commons"> | **Apache Commons Compress + Net** | ZIP/TAR/7Z archives, FTP client (the FTP server is Pakra's own) |
| <img src="https://cdn.simpleicons.org/gnu/A42E2B" width="20" alt="XZ"> | **XZ for Java** | XZ and 7Z compression support |
| <img src="https://cdn.simpleicons.org/openssl/721412" width="20" alt="BouncyCastle"> | **BouncyCastle** | Signing-keystore and certificate generation (the vault uses platform AES-256-GCM/PBKDF2) |
| <img src="https://cdn.simpleicons.org/letsencrypt/003A70" width="20" alt="apksig"> | **apksig** | APK signature scheme V1/V2/V3 re-signing and verification |
| <img src="https://cdn.simpleicons.org/gnubash/4EAA25" width="20" alt="JSch"> | **JSch** | SFTP client |
| <img src="https://cdn.simpleicons.org/json/000000" width="20" alt="Gson"> | **Gson** | JSON parsing |
| <img src="https://cdn.simpleicons.org/materialdesign/757575" width="20" alt="Material Symbols"> | **Material Symbols** | Interface icons (Apache License 2.0) |
| <img src="https://cdn.simpleicons.org/simpleicons/111111" width="20" alt="Simple Icons"> | **Simple Icons** | Coding-language logos (CC0 1.0) |
| <img src="https://cdn.simpleicons.org/rclone/3F79AD" width="20" alt="jcifs-ng"> | **jcifs-ng** | SMB2/3 client for Windows/NAS shares |
| <img src="https://cdn.simpleicons.org/mozilla/000000" width="20" alt="Rhino"> | **Rhino** | JavaScript engine for sandboxed folder scripts |
| <img src="https://cdn.simpleicons.org/simpleicons/111111" width="20" alt="ZXing"> | **ZXing** | QR code generation |
| <img src="https://cdn.simpleicons.org/magisk/00AF9C" width="20" alt="Shizuku"> | **Shizuku API** | Privileged shell access (uid 2000 / root-started) without full root |

---

## 🗺️ Roadmap

Pakra is built in honest phases. V0.3.0 already ships DEX viewing
with exact-length string replacement, manifest/ARSC string-pool
editing, a same-length clone attempt, Shizuku, SMB, a pausable
transfer queue, media player, office/EPUB preview, plugin/script
APIs and an auto-updater — each with its honest limits stated.
Next up: full smali instruction editing, a true clone binary
rewrite, jadx-grade decompilation, OAuth cloud storage, native RAR,
a background audio service and tabs/tags, with effort and risk notes:

**➡️ [docs/FEATURE_ROADMAP.md](docs/FEATURE_ROADMAP.md)**

Release history: **[docs/RELEASE_NOTES.md](docs/RELEASE_NOTES.md)**
· How Pakra compares with MT Manager VIP / apktool / jadx:
**[docs/MT_GAP_ANALYSIS.md](docs/MT_GAP_ANALYSIS.md)**

---

## 🔨 Build

- Android, package `com.j4k.pakra`, minSdk 26 (Android 8.0+),
  targetSdk 35, universal APK for all architectures.
- Release builds are permanently signed through CI secrets, so new
  versions install over old ones. See
  [`docs/SIGNING.md`](docs/SIGNING.md).
- Download the ready APK instead of building:
  **[github.com/J4K-iTeach/Pakra/releases/tag/pakra-latest](https://github.com/J4K-iTeach/Pakra/releases/tag/pakra-latest)**

## 📄 License

MIT — see [`LICENSE`](LICENSE). Language logos are from
[Simple Icons](https://simpleicons.org) (CC0 1.0), interface icons
from Material Symbols (Apache License 2.0). Engines: Apache Commons
Compress and Commons Net, XZ for Java, BouncyCastle, apksig, JSch,
Gson, jcifs-ng, Rhino, ZXing and the Shizuku API; see
[`NOTICE.md`](NOTICE.md). Privacy: [`PRIVACY.md`](PRIVACY.md)
· Security: [`SECURITY.md`](SECURITY.md)

<div align="center">

<img src="docs/pakra-logo-animated.svg" width="140" alt="Pakra animated logo">

**Pakra** — hold any file, every tool is there.

Powered by J4K iTeach

</div>
