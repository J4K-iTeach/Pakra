# Pakra Feature Roadmap

Pakra grows in honest phases: analysis first, editing second, and
nothing is claimed in the app or README before it really works.
This roadmap tracks what is **Done**, what is **Partial** (real in
V0.5.0, with stated limits), what is **Next**, and what is **Later**,
with why each item matters and a rough effort/risk note. See also
[MT_GAP_ANALYSIS.md](MT_GAP_ANALYSIS.md) for the capability-by-capability
comparison against MT Manager VIP, apktool and jadx.

- **Effort:** S = days, M = 1–3 weeks, L = a month or more of focused work.
- **Risk:** Low / Medium / High — chance of breakage, platform limits,
  signing/install problems, or maintenance burden.

---

## ✅ Done (V0.5.0)

| Icon | Feature | Why it matters | Effort / Risk |
| :---: | --- | --- | --- |
| <img src="https://cdn.simpleicons.org/materialdesign/DC2626" width="20" alt="Flat UI"> | <img src="https://cdn.simpleicons.org/android/3DDC84" width="20" alt="Mod Studio"> | **Mod Studio** — guided modding workflow, inject dex/.so/assets, string patcher, smali hook generator, overlay mod-menu project generator, rebuild+re-sign pipeline | Modders/ethical hackers get the full analyze→patch→inject→menu→resign loop on-device, honestly labeled | Done / Medium |
| <img src="https://cdn.simpleicons.org/android/3DDC84" width="20" alt="Clean drawer folders"> | **Minimal clean drawer** — places + essentials only; tools on files/wrench/All tools | No clutter, nothing unreachable (docs/DRAWER_MAP.md) | Done / Low |
| <img src="https://cdn.simpleicons.org/android/3DDC84" width="20" alt="816-extension icon sweep"> | **816-extension icon sweep** — never-blank logos/badges, dark/light visible | .md/.json fixed; every format recognizable | Done / Low |
| Flat hold-first UI, no three-dots button anywhere, compact floating tools panel (≤45% height), animations everywhere | Every tool reachable by holding a file; files stay visible; professional feel, not a LITE utility | Done / Low |
| <img src="https://cdn.simpleicons.org/python/3776AB" width="20" alt="Language icons"> | Automatic coding-language icons (~200 extensions, real logos) | `.py` shows Python, `.kt` shows Kotlin — instant recognition | Done / Low |
| <img src="https://cdn.simpleicons.org/tmux/1BB91F" width="20" alt="Dual pane"> | Dual pane, multi-select, trash + restore/auto-clean, bookmarks, history, recent, search history | Core power file-manager workflow | Done / Low |
| <img src="https://cdn.simpleicons.org/elasticsearch/005571" width="20" alt="Grep search"> | Grep content search | Find text inside files, not just names | Done / Low |
| <img src="https://cdn.simpleicons.org/nextcloud/0082C9" width="20" alt="SAF storage"> | SAF external / `Android/data` / `Android/obb` / any-folder storages, saved in drawer | Modern Android storage rules respected, setup in Add storage | Done / Medium |
| <img src="https://cdn.simpleicons.org/kalilinux/557C94" width="20" alt="Root"> | Root `su` detection, root browse of `/`, copy/move in/out, root delete, chmod/chown, remount info | Real root support, clear status on non-rooted phones | Done / Medium |
| <img src="https://cdn.simpleicons.org/magisk/00AF9C" width="20" alt="Shizuku"> | **Shizuku support** — detection, binder/permission, privileged shell (uid 2000, or root if Shizuku was root-started), setup guide | Elevated file/app operations without full root | Done / Medium |
| <img src="https://cdn.simpleicons.org/syncthing/0891D1" width="20" alt="Transfer queue"> | **Transfer queue** — pause/resume/cancel, conflict policies, per-transfer progress | Reliable big copies/downloads/uploads that survive interruptions | Done / Medium |
| <img src="https://cdn.simpleicons.org/alacritty/F46D01" width="20" alt="Terminal"> | Terminal, root shell, live logcat with filter | Developer workflow without leaving Pakra | Done / Medium |
| <img src="https://cdn.simpleicons.org/filezilla/BF0000" width="20" alt="FTP"> | FTP / SFTP / WebDAV clients | Remote files beside local storages | Done / Medium |
| <img src="https://cdn.simpleicons.org/rclone/3F79AD" width="20" alt="SMB"> | **SMB client (SMB2/3, jcifs-ng)** — list, download, upload, delete, mkdir | Browse Windows/NAS shares — the most-requested protocol | Done / Medium |
| <img src="https://cdn.simpleicons.org/wireshark/1679A7" width="20" alt="LAN discovery"> | **LAN discovery scan** | Find hosts and services on your local network | Done / Low |
| <img src="https://cdn.simpleicons.org/apache/D22128" width="20" alt="Servers"> | FTP server + Wi-Fi transfer HTTP server | Move files to/from a computer browser, no cable | Done / Medium |
| <img src="https://cdn.simpleicons.org/curl/073551" width="20" alt="Download manager"> | URL download manager | Direct downloads into chosen folders | Done / Low |
| <img src="https://cdn.simpleicons.org/cryptomator/49B942" width="20" alt="Vault"> | AES-256-GCM vault (PBKDF2, optional device-lock gate) | Private files protected at rest | Done / Medium |
| <img src="https://cdn.simpleicons.org/files/7C2D12" width="20" alt="APK browse"> | APK info, browse, inject/replace/remove entries, install | Everyday APK surgery | Done / Medium |
| <img src="https://cdn.simpleicons.org/openssl/721412" width="20" alt="Re-signing"> | APK re-signing V1/V2/V3 (own or generated RSA-2048 keystore), signature viewer | Modified APKs stay installable; verify who signed what | Done / Medium |
| <img src="https://cdn.simpleicons.org/fdroid/1976D2" width="20" alt="App manager"> | App manager + backup (base + splits), extract, uninstall | Full installed-app control | Done / Medium |
| <img src="https://cdn.simpleicons.org/7zip/000000" width="20" alt="Archives"> | ZIP / TAR / TAR.GZ / TAR.BZ2 / TAR.XZ / 7Z + GZ/BZ2/XZ, browse/test/extract. Honest limit: RAR/LZH/WIM/CAB/ISO unsupported | Complete archiver core, limits stated instead of silent failures | Done / Medium |
| <img src="https://cdn.simpleicons.org/vscodium/2F80ED" width="20" alt="Editors"> | Code editor (highlight, find/replace, undo/redo), hex editor | Edit text and bytes on-device | Done / Medium |
| <img src="https://cdn.simpleicons.org/gimp/5C5543" width="20" alt="Viewers"> | Image viewer + EXIF, SVG viewer, PDF viewer, SQLite viewer (queries, CSV export) | Open common files without other apps | Done / Low |
| <img src="https://cdn.simpleicons.org/kodi/17B2E7" width="20" alt="Media player"> | **Media player** — video/audio, playlist, seek, speed, picture-in-picture, `.srt` subtitles | Play local media without a separate player app | Done / Medium |
| <img src="https://cdn.simpleicons.org/libreofficewriter/18A303" width="20" alt="Office"> | **Office preview** — DOCX/XLSX/PPTX text extraction | Open school/work documents without heavy office suites | Done / Medium |
| <img src="https://cdn.simpleicons.org/markdown/000000" width="20" alt="EPUB"> | **EPUB reader** — chapter-by-chapter reading | Books and manuals inside Pakra | Done / Low |
| <img src="https://cdn.simpleicons.org/json/000000" width="20" alt="JSON XML tools"> | JSON/XML format/minify/validate, file diff, split/merge, image resize/convert | Daily developer utilities | Done / Low |
| <img src="https://cdn.simpleicons.org/prettier/F7B93E" width="20" alt="Batch rename"> | Storage analyzer, duplicates, large files, empty folders, batch rename (templates + history), checksums, device info | Cleanup and verification tools | Done / Low |
| <img src="https://cdn.simpleicons.org/materialdesignicons/2196F3" width="20" alt="Settings"> | Complete functional Settings (11 sections), hide-tools option, settings export/import backup, rich About screen | No dead settings rows, no plain-text About, setup survives a new phone | Done / Low |
| <img src="https://cdn.simpleicons.org/obsidian/7C3AED" width="20" alt="Themes"> | Dark/light themes, background file operations | Same layout both themes; long jobs don't block UI | Done / Low |
| <img src="https://cdn.simpleicons.org/github/181717" width="20" alt="Auto-updater"> | **Auto-updater** — GitHub release check, download, install prompt (never silent) | Stay current without hunting release pages | Done / Low |
| <img src="https://cdn.simpleicons.org/androidstudio/3DDC84" width="20" alt="Plugin API"> | **Plugin API** — intent discovery, documented in [PLUGINS.md](PLUGINS.md) | Other apps can add tools to Pakra | Done / Medium |
| <img src="https://cdn.simpleicons.org/mozilla/000000" width="20" alt="Script engine"> | **Script engine (Rhino JS)** — sandboxed to a chosen folder | User automations without silent root/vault access | Done / Medium |
| <img src="https://cdn.simpleicons.org/dotnet/512BD4" width="20" alt="PE EXE analyzer"> | **PE/EXE binary analyzer** — headers, sections, entropy, imports, exports, strings, disassembly-lite, xrefs + risk, packer detector, PE resource extractor, DLL dependency tree, VirusTotal hash link, HTML report | Inspect Windows executables on Android. Honest limit: a compiled `.exe` contains no original source code to recover | Done / Medium |
| <img src="https://cdn.simpleicons.org/linux/333333" width="20" alt="ELF analyzer"> | **ELF binary analyzer** — headers, sections, symbols, imports/exports, entropy, strings | Inspect Linux/Android native binaries and `.so` files | Done / Medium |
| <img src="https://cdn.simpleicons.org/openjdk/ED8B00" width="20" alt="DEX"> | **DEX tools** — classes/strings/methods, smali-like signature view, pseudo-Java view, xref/find-usages, search, repair, compare | Understand what code an APK contains and where it is used | Done / Medium |
| <img src="https://cdn.simpleicons.org/xml/005FAD" width="20" alt="Manifest"> | **Manifest (AXML) viewer** + search — decoded binary `AndroidManifest.xml` | Read package/permissions/components without a computer | Done / Medium |
| <img src="https://cdn.simpleicons.org/json/000000" width="20" alt="ARSC"> | **resources.arsc strings** view/search/compare, CSV translation export/import | See compiled app strings, localize with CSV round-trips | Done / Medium |
| <img src="https://cdn.simpleicons.org/cplusplus/00599C" width="20" alt="Native libraries"> | **Native libs explorer** — `.so` per ABI with sizes | Spot architecture support and bloat | Done / Low |
| <img src="https://cdn.simpleicons.org/bitwarden/175DDC" width="20" alt="Security scan"> | **Permissions risk report, secret/URL finder, anti-tamper/packer scan** | Dangerous permissions, hardcoded secrets and protectors explained in plain language | Done / Medium |
| <img src="https://cdn.simpleicons.org/materialdesign/00897B" width="20" alt="Components"> | **Components explorer** — activities, services, receivers, providers | See an app's entry points and background parts | Done / Low |
| <img src="https://cdn.simpleicons.org/git/F05032" width="20" alt="APK compare"> | **APK compare** — entries, version and signature diff | Know exactly what changed between two builds | Done / Medium |
| <img src="https://cdn.simpleicons.org/7zip/000000" width="20" alt="Extract and shrink"> | **Extract resources, resource shrinker** (report + remove-copy), **project extract/rebuild** | Reuse assets, trim bloat, edit an APK as a project folder | Done / Medium |
| <img src="https://cdn.simpleicons.org/googleplay/414141" width="20" alt="Bundles"> | **AAB / APKS / XAPK bundle browse + APKS/XAPK split merge** | Inspect modern containers and merge splits into one APK | Done / Medium |
| <img src="https://cdn.simpleicons.org/gradle/02303A" width="20" alt="Zipalign"> | **Zipalign check** | Verify alignment for install performance | Done / Low |
| <img src="https://cdn.simpleicons.org/hashcat/000000" width="20" alt="Toolbox"> | **Extra toolbox** — hash, SHA-256 speed test, encode/decode, QR generator (ZXing), password/UUID generator, regex tester, timestamp converter, color converter, text statistics, translator dictionary (CSV), Markdown preview, font viewer | One-tap utilities, no extra apps | Done / Low |

---

## 🟡 Partial in V0.3.0 (real, with honest limits)

| Icon | Feature | What works today | Limit / what is still missing |
| :---: | --- | --- | --- |
| <img src="https://cdn.simpleicons.org/openjdk/ED8B00" width="20" alt="DEX editing"> | DEX string replacement | Exact-length string replace with checksum/signature fixing, plus repair and compare | No full smali instruction editing or reassembling yet (Next) |
| <img src="https://cdn.simpleicons.org/xml/005FAD" width="20" alt="Manifest editing"> | Manifest (AXML) value editing | String-pool value edits that fit the existing length, written to a modified copy and re-signed | Values longer than the original slot cannot be written yet |
| <img src="https://cdn.simpleicons.org/json/000000" width="20" alt="ARSC editing"> | resources.arsc value editing | String view/edit that fits the existing pool, CSV translation export/import, compare, search | No full arsc rebuild with resized pools/offsets yet |
| <img src="https://cdn.simpleicons.org/android/3DDC84" width="20" alt="Clone"> | Package clone | Same-length package-name replacement + re-sign attempt | May fail on provider authorities/signature checks; true binary-rewrite clone is Next |
| <img src="https://cdn.simpleicons.org/nextcloud/0082C9" width="20" alt="Cloud"> | Cloud storage | Nextcloud via WebDAV, cloud link openers | OAuth sign-in (Drive/Dropbox/OneDrive) deferred (Next) |
| <img src="https://cdn.simpleicons.org/libreofficewriter/18A303" width="20" alt="Office preview"> | Office preview | DOCX/XLSX/PPTX extracted text/tables | Not pixel-perfect office rendering |
| <img src="https://cdn.simpleicons.org/kodi/17B2E7" width="20" alt="Media playback"> | Media playback | Playlist, seek, speed, PiP, `.srt` subtitles | No background audio service yet (Next) |
| <img src="https://cdn.simpleicons.org/dotnet/512BD4" width="20" alt="Disassembly"> | Binary disassembly | Disassembly-lite with xrefs and risk summary | Not a full interactive disassembler/decompiler |

---

## 🔜 Next

| Icon | Feature | Why it matters | Effort / Risk |
| :---: | --- | --- | --- |
| <img src="https://cdn.simpleicons.org/openjdk/ED8B00" width="20" alt="Smali editing"> | Full smali instruction editing (disassemble, edit, reassemble) | Turns DEX analysis into real modding; the biggest remaining gap vs MT Manager | L / High — smali assembler correctness, multidex, verification failures can produce uninstallable APKs; must keep the re-sign + zipalign pipeline |
| <img src="https://cdn.simpleicons.org/android/3DDC84" width="20" alt="True clone"> | True package clone (binary rewrite) | Install a second copy of an app side by side, reliably | L / High — AXML + arsc + DEX rewriting together; providers/authorities and signature checks break clones in app-specific ways |
| <img src="https://cdn.simpleicons.org/androidstudio/3DDC84" width="20" alt="Decompile"> | jadx-grade decompilation | Readable Java-like source from DEX, not just pseudo-Java signatures | L / High — decompiler size/correctness on-device; output quality varies per app |
| <img src="https://cdn.simpleicons.org/googledrive/4285F4" width="20" alt="OAuth cloud"> | OAuth cloud storage (Google Drive, Dropbox, OneDrive) | Files everywhere with real sign-in, beyond WebDAV/link openers | L / High — OAuth, API quotas, per-provider review/verification, token security |
| <img src="https://cdn.simpleicons.org/7zip/000000" width="20" alt="RAR"> | Native RAR extraction (RAR4/RAR5) | Many shared archives are still `.rar` | M–L / Medium–High — proprietary format; library licensing and native-code size |
| <img src="https://cdn.simpleicons.org/audacity/0000CC" width="20" alt="Background audio"> | Background audio service | Keep music playing with the screen off / app minimized | M / Medium — foreground-service and notification rules, media-session integration |
| <img src="https://cdn.simpleicons.org/tmux/1BB91F" width="20" alt="Tabs and tags"> | Tabs & tags / smart collections | Multiple folders open at once; organize by meaning ("school", "mods"), not only by folder | M / Medium — per-tab state restoration, indexing cost, must stay fast on huge folders |

---

## 🌙 Later

| Icon | Feature | Why it matters | Effort / Risk |
| :---: | --- | --- | --- |
| <img src="https://cdn.simpleicons.org/webauthn/3423A6" width="20" alt="App lock"> | App lock / biometric lock | Protect Pakra itself and the vault with fingerprint/PIN | S–M / Low–Medium — biometric API differences across OEMs; recovery path must not lock users out |
| <img src="https://cdn.simpleicons.org/figma/F24E1E" width="20" alt="Themes and icon packs"> | Themes & icon packs | Personal identity beyond red/cream, matching user setups | M / Medium — theme engine must cover every screen; icon-pack mapping for file types |
| <img src="https://cdn.simpleicons.org/materialdesign/757575" width="20" alt="Split screen"> | Split-screen / floating window mode | Pakra beside another app for drag-and-drop workflows | M / Medium — Android multi-window quirks per OEM; layout must adapt, not shrink |
| <img src="https://cdn.simpleicons.org/cryptomator/49B942" width="20" alt="Encrypted archives"> | Encrypted archive creation (password ZIP/7Z) | Share protected archives, complementing the vault | M / Medium — crypto format compatibility with desktop tools must be tested |
| <img src="https://cdn.simpleicons.org/syncthing/0891D1" width="20" alt="Sync folders"> | Sync folders (two-way, scheduled) | Keep phone and server/NAS folders mirrored | L / High — conflict handling is the hard part; data-loss risk if wrong |
| <img src="https://cdn.simpleicons.org/dotnet/512BD4" width="20" alt="Deeper binary tools"> | Deeper binary tools (full disassembly view, PE resource editor) | Go beyond disassembly-lite toward real reverse engineering | L / High — disassembler size/licensing; keep honest limits (no source recovery) |

---

## Principles

1. **Analysis before editing.** Pakra first shows what is really in a
   file (manifest, DEX, arsc, PE/ELF); editing ships only when the
   round-trip is proven on real files.
2. **Never fake a feature.** Partial tools say they are partial in the
   app and here — exact-length DEX strings, fits-length manifest/ARSC
   values, same-length clone attempts — with no placeholder buttons
   pretending to do more.
3. **Honest limits.** A compiled `.exe`/`.so`/DEX does not contain
   original source code; Pakra shows structure, symbols, strings and
   pseudo-Java, and labels them as such.
4. **Install-over always.** Every release keeps the same permanent
   signing so updates never require uninstalling.
5. **Fast on real phones.** New engines must not make everyday
   browsing heavy; heavy work runs in the background.

Powered by J4K iTeach, Inc.
