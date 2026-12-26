# Pakra vs MT Manager VIP / apktool / jadx — Gap Analysis

An honest, capability-by-capability comparison. MT Manager (especially
the paid VIP tier) is the on-device benchmark; apktool is the desktop
decode/rebuild benchmark; jadx is the decompilation benchmark. Pakra
V0.5.0 already covers most everyday ground and beats all three in a
few areas (EXE/binary analysis, QR/toolbox, updater, scripts) — but
full smali instruction editing, a true clone rewrite and jadx-grade
decompilation are still real gaps, and this document says so plainly.

**Status key:** ✅ Done — comparable capability shipped ·
🟡 Partial — real and usable, with the stated limit ·
❌ Missing — not shipped yet (see [FEATURE_ROADMAP.md](FEATURE_ROADMAP.md)) ·
⭐ Pakra advantage — Pakra goes beyond the benchmark here.

---

## Capability table

| Icon | Capability | MT Manager VIP / apktool / jadx | Pakra V0.5.0 | Notes |
| :---: | --- | --- | :---: | --- |
| <img src="https://cdn.simpleicons.org/openjdk/ED8B00" width="20" alt="DEX and smali"> | <img src="https://cdn.simpleicons.org/android/3DDC84" width="20" alt="Mod Studio"> | Mod Studio / mod menu | MT: no guided mod-menu workflow or template generator | ⭐ Pakra advantage | Guided analyze→patch→inject→overlay-menu→rebuild→re-sign, compilable overlay mod-menu project generator, smali hook snippets, inject dex/.so/assets. Honest: overlay service must be declared in host manifest; re-sign required |
| DEX / smali | MT: full smali editor + assembler. apktool: full smali decode/rebuild. jadx: Java decompile | 🟡 Partial | Classes/strings/methods, smali-like signature view, pseudo-Java view, xref/find-usages, search, repair, compare, exact-length string replace with checksum/signature fix. **Missing:** full smali instruction editing/reassembling and jadx-grade decompile — both Next on the roadmap |
| <img src="https://cdn.simpleicons.org/json/000000" width="20" alt="ARSC"> | resources.arsc | MT: arsc editor. apktool: full resource decode/rebuild | 🟡 Partial | Strings view/search/compare, fits-length value edit, CSV translation export/import. **Missing:** full arsc rebuild with resized string pools/offsets |
| <img src="https://cdn.simpleicons.org/xml/005FAD" width="20" alt="Manifest"> | AndroidManifest (AXML) | MT: manifest editor. apktool: full XML decode/rebuild | 🟡 Partial | Decoded viewer + search, string-pool value edit when the new value fits, modified copy + re-sign. **Missing:** arbitrary-length manifest rewriting |
| <img src="https://cdn.simpleicons.org/android/3DDC84" width="20" alt="Clone"> | App clone | MT VIP: one-tap clone with package rewrite | 🟡 Partial | Same-length package replacement + re-sign attempt. Honest limit: may fail on provider authorities/signature checks. True binary-rewrite clone is Next |
| <img src="https://cdn.simpleicons.org/openssl/721412" width="20" alt="Signing"> | APK signing | MT: sign with default/custom keys | ✅ Done | V1/V2/V3 re-signing, signature viewer with fingerprints/validity |
| <img src="https://cdn.simpleicons.org/letsencrypt/003A70" width="20" alt="Custom keys"> | Custom signing keys | MT VIP: import your own keystore | ✅ Done | Sign with your own keystore or a generated RSA-2048 keystore |
| <img src="https://cdn.simpleicons.org/googletranslate/4285F4" width="20" alt="Translate"> | Translation tools | MT VIP: built-in string translation | 🟡 Partial | ARSC CSV translation export/import for external translators + offline CSV dictionary. No built-in online translation service |
| <img src="https://cdn.simpleicons.org/7zip/000000" width="20" alt="Resource shrink"> | Resource shrinker | MT VIP: remove unused resources/languages | 🟡 Partial | Shrinker report + remove-resources copy. Less surgical than MT's per-resource/language pruning |
| <img src="https://cdn.simpleicons.org/gradle/02303A" width="20" alt="Project mode"> | Project extract / rebuild | apktool: full decode to smali+XML, rebuild. MT: project-style editing | 🟡 Partial | Extract APK to a project folder, edit files, rebuild + re-sign. Not a full apktool-style smali/XML decode |
| <img src="https://cdn.simpleicons.org/filezilla/BF0000" width="20" alt="Network protocols"> | Network: FTP / SFTP / WebDAV / SMB | MT: FTP/SFTP/WebDAV/SMB clients (some VIP) | ✅ Done | All four clients (SMB2/3 via jcifs-ng: list/download/upload/delete/mkdir), plus FTP server, Wi-Fi transfer server, LAN discovery and a pausable transfer queue |
| <img src="https://cdn.simpleicons.org/magisk/00AF9C" width="20" alt="Root and Shizuku"> | Root / Shizuku | MT: root support; Shizuku in newer builds | ✅ Done | Real `su` detection, root browse/copy/move/delete, chmod/chown, remount info; Shizuku detection, binder/permission, privileged shell (uid 2000 or root-started), setup guide |
| <img src="https://cdn.simpleicons.org/androidstudio/3DDC84" width="20" alt="Plugins"> | Plugins | MT: limited plugin support | ✅ Done ⭐ | Plugin API via intent discovery, documented in [PLUGINS.md](PLUGINS.md) |
| <img src="https://cdn.simpleicons.org/nextcloud/0082C9" width="20" alt="Cloud"> | Cloud storage | MT: several cloud drives (VIP) | 🟡 Partial | Nextcloud via WebDAV + cloud link openers. OAuth sign-in (Drive/Dropbox/OneDrive) deferred — Next on the roadmap |
| <img src="https://cdn.simpleicons.org/git/F05032" width="20" alt="Text and hex compare"> | Text / hex compare | MT: text compare, hex editor | ✅ Done | Line-by-line file diff, hex editor, plus APK/DEX/ARSC compare MT does not bundle the same way |
| <img src="https://cdn.simpleicons.org/elasticsearch/005571" width="20" alt="Search and replace"> | Search / replace | MT: file + content search/replace | ✅ Done | Grep content search with history, editor find/replace, DEX/manifest/ARSC search, batch rename templates + history |
| <img src="https://cdn.simpleicons.org/googleplay/414141" width="20" alt="Bundle merge"> | APKS / XAPK bundle merge | MT: split merge support | ✅ Done | Browse AAB/APKS/XAPK and merge splits into a single installable APK |
| <img src="https://cdn.simpleicons.org/github/181717" width="20" alt="Auto-updater"> | Auto-updater | MT: in-app update prompts | ✅ Done ⭐ | GitHub release check + download + install prompt, never silent; free, no VIP tier |
| <img src="https://cdn.simpleicons.org/mozilla/000000" width="20" alt="Script engine"> | Script engine | MT: no general user scripting | ✅ Done ⭐ | Rhino JavaScript scripts, sandboxed to a chosen folder |
| <img src="https://cdn.simpleicons.org/kodi/17B2E7" width="20" alt="Media player"> | Media player | MT: basic audio/video playback | 🟡 Partial | Playlist, seek, speed, picture-in-picture, `.srt` subtitles. **Missing:** background audio service (Next) |
| <img src="https://cdn.simpleicons.org/libreofficewriter/18A303" width="20" alt="Office and EPUB"> | Office / EPUB preview | MT: limited document preview | 🟡 Partial | DOCX/XLSX/PPTX extracted text/tables + EPUB chapter reader. Not pixel-perfect office rendering |
| <img src="https://cdn.simpleicons.org/dotnet/512BD4" width="20" alt="EXE and binary analysis"> | EXE / DLL / ELF binary analysis | MT/apktool/jadx: not their job | ✅ Done ⭐ | PE/ELF headers, sections, entropy, imports/exports, strings, disassembly-lite, xrefs + risk, packer detector, PE resource extractor, DLL dependency tree, VirusTotal hash link, HTML report. Honest limit: no original source exists inside a compiled binary to recover |
| <img src="https://cdn.simpleicons.org/simpleicons/111111" width="20" alt="QR and tools"> | QR & toolbox | MT: assorted small tools, some VIP | ✅ Done ⭐ | QR generator (ZXing), hash + SHA-256 speed test, encode/decode, password/UUID, regex, timestamp, color, text stats, secret/URL finder, anti-tamper scan, AES-256-GCM vault — all free |
| <img src="https://cdn.simpleicons.org/7zip/000000" width="20" alt="Archives"> | Archives | MT: ZIP/RAR/7Z and more | 🟡 Partial | ZIP/TAR family/7Z/GZ/BZ2/XZ create/extract/browse/test. **Missing:** RAR/LZH/WIM/CAB/ISO — native RAR is Next; Pakra states the limit instead of failing silently |
| <img src="https://cdn.simpleicons.org/androidstudio/3DDC84" width="20" alt="Decompiler"> | jadx-grade decompilation | jadx: full Java-like decompile with navigation | ❌ Missing | Pseudo-Java signature view only today. jadx-grade decompile is Next on the roadmap |

---

## Honest summary

| Icon | Area | Verdict |
| :---: | --- | --- |
| <img src="https://cdn.simpleicons.org/android/3DDC84" width="20" alt="Everyday file manager"> | Everyday file manager + network + root/Shizuku | **At or beyond MT** — dual pane, transfer queue, all four protocols, servers, LAN discovery, vault, toolbox, no VIP paywall |
| <img src="https://cdn.simpleicons.org/openjdk/ED8B00" width="20" alt="APK modding"> | APK modding depth | **Behind MT VIP / apktool** — Pakra views, searches, xrefs and does exact-length/fits-length edits; full smali editing, full arsc/manifest rewrite and true clone are the remaining gaps |
| <img src="https://cdn.simpleicons.org/androidstudio/3DDC84" width="20" alt="Decompilation"> | Decompilation | **Behind jadx** — pseudo-Java signatures today, jadx-grade output is Next |
| <img src="https://cdn.simpleicons.org/dotnet/512BD4" width="20" alt="Binary analysis"> | EXE/DLL/ELF analysis, QR/toolbox, scripts, plugins, updater | **Pakra advantage** — capabilities the benchmarks do not offer, free in one app |

## Closing the gaps (Next, in roadmap order)

1. Full smali instruction editing (disassemble → edit → reassemble).
2. True package clone via binary rewrite (AXML + arsc + DEX together).
3. jadx-grade decompilation on-device.
4. OAuth cloud storage, native RAR, background audio service, tabs/tags.

Details, effort and risk for each: [FEATURE_ROADMAP.md](FEATURE_ROADMAP.md).

Powered by J4K iTeach, Inc.
