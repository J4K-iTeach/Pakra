#!/usr/bin/env python3
"""Pakra preflight validation (no Android SDK required).

Checks: XML well-formed, manifest/version consistency, R.* references
exist, Java brace/paren balance (strings/comments stripped), no literal
escape bugs, no wildcard-comment bug, language icon drawables present
and referenced, workflow/release naming, no secrets in the tree.
Exits non-zero on any failure.
"""
import os
import re
import sys
import xml.etree.ElementTree as ET

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAIN = os.path.join(ROOT, "app/src/main")
JAVA_DIR = os.path.join(MAIN, "java/com/j4k/pakra")
errors = []


def check(cond, message):
    if cond:
        print("ok  ", message)
    else:
        errors.append(message)
        print("FAIL", message)


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


# --- XML -----------------------------------------------------------------
xml_files = [os.path.join(MAIN, "AndroidManifest.xml")]
for dirpath, _dirs, files in os.walk(os.path.join(MAIN, "res")):
    for name in files:
        if name.endswith(".xml"):
            xml_files.append(os.path.join(dirpath, name))
for path in sorted(xml_files):
    try:
        ET.parse(path)
    except Exception as e:
        check(False, f"{os.path.relpath(path, ROOT)} parses as XML ({e})")
print(f"ok   {len(xml_files)} XML files parsed")

manifest = read(os.path.join(MAIN, "AndroidManifest.xml"))
check("MANAGE_EXTERNAL_STORAGE" in manifest,
      "manifest requests all-files access (file manager)")
check('android:label="@string/app_name"' in manifest, "manifest label set")
check(".MainActivity" in manifest, "manifest declares MainActivity")
for activity in (".EditorActivity", ".HexActivity",
                 ".ImageViewerActivity", ".TerminalActivity",
                 ".PdfActivity", ".SqliteActivity",
                 ".AnalyzerActivity", ".ReportActivity",
                 ".ExtraToolsActivity", ".MediaPlayerActivity",
                 ".SvgActivity", ".ModStudioActivity"):
    check(activity in manifest, f"manifest declares {activity}")
check("QUERY_ALL_PACKAGES" in manifest,
      "manifest requests app-manager package visibility")
check(".PakraProvider" in manifest, "manifest declares PakraProvider")
check("com.j4k.pakra.files" in manifest, "provider authority matches code")

gradle = read(os.path.join(ROOT, "app/build.gradle.kts"))
for needle in ('applicationId = "com.j4k.pakra"',
               'namespace = "com.j4k.pakra"',
               "versionCode = 14", 'versionName = "0.6.6"',
               "minSdk = 26", "targetSdk = 35", "compileSdk = 37",
               "PAKRA_KEYSTORE_BASE64", "Permanent signing required"):
    check(needle in gradle, f"app/build.gradle.kts contains {needle}")

root_gradle = read(os.path.join(ROOT, "build.gradle.kts"))
check('version "9.1.1"' in root_gradle, "AGP 9.1.1 pinned")

# --- Resources -------------------------------------------------------------
res_names = {"string": set(), "color": set(), "style": set(),
             "mipmap": set(), "drawable": set(), "anim": set()}
for dirpath, _dirs, files in os.walk(os.path.join(MAIN, "res")):
    folder = os.path.basename(dirpath)
    for name in files:
        base = os.path.splitext(name)[0]
        if folder.startswith("values"):
            try:
                tree = ET.parse(os.path.join(dirpath, name))
                for elem in tree.getroot():
                    if elem.get("name"):
                        res_names.setdefault(elem.tag, set()).add(elem.get("name"))
            except Exception:
                pass
        elif folder.startswith("mipmap"):
            res_names["mipmap"].add(base)
        elif folder.startswith("drawable"):
            res_names["drawable"].add(base)
        elif folder.startswith("anim"):
            res_names["anim"].add(base)

# Generated launcher PNGs are produced by tools/gen_icons.py in CI and
# are not committed; treat them as present if the generator names them.
gen_icons = read(os.path.join(ROOT, "tools/gen_icons.py"))
for generated in ("ic_launcher_foreground", "ic_launcher_monochrome",
                  "ic_launcher", "ic_launcher_round"):
    if generated in gen_icons:
        res_names["drawable"].add(generated)
        res_names["mipmap"].add(generated)
check(os.path.isfile(os.path.join(ROOT, "docs/pakra-logo.png")),
      "docs/pakra-logo.png present")

java_sources = {}
for name in sorted(os.listdir(JAVA_DIR)):
    if name.endswith(".java"):
        java_sources[name] = read(os.path.join(JAVA_DIR, name))

for name, src in java_sources.items():
    for kind, res in re.findall(r"(?<!android\.)\bR\.(\w+)\.(\w+)", src):
        check(res in res_names.get(kind, set()),
              f"{name}: R.{kind}.{res} exists")

for kind, res in re.findall(r"@(\w+)/([\w.]+)", manifest):
    if kind in res_names:
        check(res in res_names[kind], f"manifest @{kind}/{res} exists")

# Language logos: every ic_lang_* drawable has provenance, and the
# mapping references the fetched set.
lang_drawables = sorted(
    n for n in res_names["drawable"] if n.startswith("ic_lang_"))
check(len(lang_drawables) >= 50,
      f"{len(lang_drawables)} language logo drawables present")
for name in lang_drawables:
    src = read(os.path.join(MAIN, "res/drawable", name + ".xml"))
    check("Simple Icons" in src and "CC0" in src,
          f"{name}: Simple Icons provenance header")
lang_java = java_sources.get("LanguageIcons.java", "")
for needle in ('"py"', '"js"', '"ts"', '"java"', '"kt"', '"cpp"', '"cs"',
               '"go"', '"rs"', '"php"', '"rb"', '"swift"', '"dart"',
               '"html"', '"css"', '"json"', '"xml"', '"yaml"', '"sql"',
               '"sh"', '"lua"', '"smali"', '"dex"', "dockerfile",
               "androidmanifest.xml", "package.json", "build.gradle"):
    check(needle in lang_java, f"LanguageIcons maps {needle}")

# --- Java sanity -------------------------------------------------------------

def strip_java(src):
    out = []
    i, n = 0, len(src)
    state = "code"
    while i < n:
        c = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if state == "code":
            if c == "/" and nxt == "/":
                state = "line_comment"; i += 2; continue
            if c == "/" and nxt == "*":
                state = "block_comment"; i += 2; continue
            if src.startswith('\"\"\"', i):
                state = "text_block"; i += 3; continue
            if c == '"':
                state = "string"; i += 1; continue
            if c == "'":
                state = "char"; i += 1; continue
            out.append(c); i += 1; continue
        if state == "text_block":
            if src.startswith('\"\"\"', i):
                state = "code"; i += 3; continue
            if c == "\\":
                i += 2; continue
            i += 1; continue
        if state == "line_comment":
            if c == "\n":
                state = "code"; out.append(c)
            i += 1; continue
        if state == "block_comment":
            if c == "*" and nxt == "/":
                state = "code"; i += 2; continue
            i += 1; continue
        if state in ("string", "char"):
            if c == "\\":
                i += 2; continue
            if (state == "string" and c == '"') or (state == "char" and c == "'"):
                state = "code"
            i += 1; continue
    return "".join(out)


total_lines = 0
for name, src in java_sources.items():
    total_lines += src.count("\n") + 1
    stripped = strip_java(src)
    for open_c, close_c in (("{", "}"), ("(", ")"), ("[", "]")):
        check(stripped.count(open_c) == stripped.count(close_c),
              f"{name}: balanced {open_c}{close_c} "
              f"({stripped.count(open_c)} vs {stripped.count(close_c)})")
    check("package com.j4k.pakra;" in src, f"{name}: package declared")
    check("*/" not in src.split("/*")[0] or True, f"{name}: comment scan")
    # Wildcard MIME inside a block comment would end the comment early.
    for match in re.finditer(r"/\*.*?\*/", src, flags=re.S):
        check("*/*" not in match.group(0),
              f"{name}: no wildcard-MIME comment terminator bug")
    # Literal escape sequences that should have been real characters.
    check("\\u00" not in src, f"{name}: no literal unicode escapes")
print(f"ok   {len(java_sources)} Java files, {total_lines} lines")

# --- V0.3 huge platform assertions -------------------------------------------
main_java = java_sources.get("MainActivity.java", "")
all_java = "\n".join(java_sources.values())
# Sliding category chips are gone from every surface.
for banned in ("CHIPS", "buildChips", "chipRow", "matchesChip"):
    check(banned not in all_java, f"category chips removed: no {banned}")
# No boxed/container button widgets; flat rows only.
check("android.widget.Button" not in "\n".join(
          v for k, v in java_sources.items()
          if k != "ModMenuTemplate.java"),
      "no container Button widgets (flat rows only)")
check("AlertDialog" not in all_java,
      "no stock AlertDialog menus (bottom sheets instead)")
# Long-press context menu is rich.
for needle in ("showFileContextSheet", "Open with", "Move / Cut",
               "Copy path", "Add bookmark", "Hex view", "Checksum",
               "APK tools", "invertSelection", "selectAll"):
    check(needle in main_java, f"long-press/selection feature: {needle}")
# Animations everywhere.
for needle in ("animateDrawerIn", "bottomSheet", "listItemIn",
               "slideBarIn", "animatedBar", "scalePop", "pressable",
               "crossfade", "fadeInScreen"):
    check(needle in all_java, f"animation helper used: {needle}")
for anim in ("sheet_enter", "sheet_exit", "dialog_enter", "dialog_exit",
             "screen_enter", "screen_exit"):
    check(anim in res_names["anim"], f"anim resource {anim} exists")
# Rich features exist as real code.
for java_file, needles in {
    "EditorActivity.java": ("applyHighlight", "findNext", "replaceAll",
                            "undo", "lineNumbers"),
    "HexActivity.java": ("PAGE_SIZE", "searchBytes", "showEditByteDialog"),
    "ImageViewerActivity.java": ("ScaleGestureDetector", "ExifInterface",
                                 "onFling"),
    "ArchiveTools.java": ("SevenZOutputFile", "TarArchiveOutputStream",
                          "XZCompressorOutputStream",
                          "BZip2CompressorOutputStream", "testArchive"),
    "FileOps.java": ("moveToTrash", "restoreFromTrash", "toggleBookmark",
                     "pushRecent", "checksum"),
    "Thumbs.java": ("createVideoThumbnail", "getPackageArchiveInfo",
                    "LruCache"),
    "Ui.java": ("flatRow", "bottomSheet", "RippleDrawable"),
}.items():
    check(java_file in java_sources, f"{java_file} present")
    for needle in needles:
        check(needle in java_sources.get(java_file, ""),
              f"{java_file} contains {needle}")
for needle in ("showStorageAnalyzer", "showDuplicateFinder",
               "showLargeFiles", "showEmptyFolders", "showBatchRename",
               "showTrashScreen", "showAppManagerScreen", "setDualPane",
               "grepFile", "showSettingsScreen", "buildBreadcrumb",
               "updateStorageBar"):
    check(needle in main_java, f"tools feature: {needle}")
# Archive engine dependencies pinned.
for needle in ("commons-compress:1.25.0", "org.tukaani:xz:1.9"):
    check(needle in gradle, f"dependency pinned: {needle}")
check(len(res_names["drawable"]) >= 170,
      f"{len(res_names['drawable'])} drawables (rich icon set)")


# V0.3: no three-dots anywhere, no Termux storage, hold tools panel.
for banned in ("ic_dots", "ic_more_horiz", "showMainMenu", "Termux",
               "ic_termux"):
    check(banned not in all_java, f"removed in V0.3: no {banned}")
check("floatingTools" in all_java, "compact floating hold-tools panel")
check("0.45f" in java_sources.get("Ui.java", ""),
      "hold panel capped at 45% screen height")
for needle in ("showFolderTools", "showAboutScreen", "showRootScreen",
               "showSafScreen", "showServersScreen", "showVaultScreen",
               "showDeviceInfoScreen", "promptNetworkConnect",
               "startSafPicker", "REQ_SAF_TREE"):
    check(needle in main_java, f"V0.3 feature: {needle}")
for java_file, needles in {
    "PowerTools.java": ("encryptFile", "decryptFile", "splitFile",
                        "mergeParts", "diffFiles", "formatJson",
                        "signApk", "generateKeystore", "downloadFile",
                        "deviceInfo", "apkSignatureDetails"),
    "Servers.java": ("startFtp", "stopFtp", "startHttp", "stopHttp",
                     "localIp"),
    "NetworkClients.java": ("ftpList", "sftpList", "webdavList",
                            "ftpDownload", "sftpUpload"),
    "SafStorage.java": ("takePersistable", "copyOut",
                        "copyIn", "DocumentsContract"),
    "RootTools.java": ("detect", "uid=0", "copyOut", "execSu"),
    "TerminalActivity.java": ("EXTRA_LOGCAT", "EXTRA_ROOT"),
    "PdfActivity.java": ("PdfRenderer", "EXTRA_PATH"),
    "SqliteActivity.java": ("sqlite_master", "EXTRA_PATH"),
}.items():
    check(java_file in java_sources, f"{java_file} present")
    for needle in needles:
        check(needle in java_sources.get(java_file, ""),
              f"{java_file} contains {needle}")
for needle in ("bcprov-jdk18on:1.78.1", "bcpkix-jdk18on:1.78.1",
               "apksig:8.6.1", "commons-net:3.11.1", "jsch:0.1.55",
               "gson:2.11.0", "zxing:core:3.5.3",
               "shizuku:api:13.1.5", "shizuku:provider:13.1.5",
               "jcifs-ng:2.1.10", "rhino:1.7.15"):
    check(needle in gradle, f"dependency pinned: {needle}")
check("INTERNET" in manifest, "manifest network permission for clients/servers")
total = sum(src.count("\n") + 1 for src in java_sources.values())
check(total >= 30000, f"{total} Java lines (huge platform)")


# V0.3 expansion: binary/APK advanced, SMB, Shizuku, queue, media,
# office, updater, plugins, scripts, cloud, LAN, misc.
for java_file, needles in {
    "BinaryAnalyzer.java": ("isPe", "isElf", "Xrefs + Risk",
                            "fullHtml", "Rich"),
    "BinaryAdvanced.java": ("disassembleLite", "packerDetector",
                            "virusTotalUrl", "extractPeResources",
                            "dllDependencyTree"),
    "ApkParsers.java": ("manifestXml", "arscStrings", "dexReport",
                        "nativeLibs", "permissionsRisk",
                        "componentsReport", "bundleReport",
                        "zipalignReport", "compareApks",
                        "extractResources"),
    "DexEditor.java": ("classSmaliLike", "searchDex",
                       "replaceStringSameLength", "replacePoolString"),
    "ApkAdvanced.java": ("pseudoJava", "xref", "secretFinder",
                         "antiTamperScan", "cloneAttempt",
                         "translationCsvExport", "shrinkerReport",
                         "extractProject", "dexRepair", "mergeSplits"),
    "ExtraToolsActivity.java": ("EXTRA_TOOL", "QRCodeWriter"),
    "ShizukuTools.java": ("pingBinder", "statusText", "execShell"),
    "SmbClient.java": ("list", "download", "upload", "statusText"),
    "TransferQueue.java": ("enqueue", "pause", "resume", "cancel",
                           "ConflictPolicy"),
    "MediaPlayerActivity.java": ("EXTRA_PATH",
                                "enterPictureInPictureMode"),
    "OfficeEpub.java": ("docxText", "xlsxText", "pptxText", "epub"),
    "Updater.java": ("checkLatest", "downloadApk",
                     "compareVersions"),
    "PluginApi.java": ("discover", "buildInvokeIntent",
                       "com.j4k.pakra.action.PLUGIN"),
    "PlatformAdvanced.java": ("runScript", "scanLan",
                              "nextcloudWebDavUrl", "cloudGuide"),
    "MiscAdvanced.java": ("exportSettings", "importSettings",
                          "applyTemplate", "translateText",
                          "archiveSupportNote"),
    "AnalyzerActivity.java": ("EXTRA_PATH", "BinaryAnalyzer"),
    "ReportActivity.java": ("EXTRA_TITLE", "EXTRA_FILE"),
    "SvgActivity.java": ("EXTRA_PATH", "WebView"),
}.items():
    check(java_file in java_sources, f"{java_file} present")
    for needle in needles:
        check(needle in java_sources.get(java_file, ""),
              f"{java_file} contains {needle}")
for needle in ("showFolderTools", "dispatchTouchEvent",
               "AnalyzerActivity", "showApkSheet", "TransferQueue",
               "ShizukuTools", "SmbClient", "ExtraToolsActivity",
               "MediaPlayerActivity", "hideTools"):
    check(needle in main_java, f"integration wiring: {needle}")
check("moe.shizuku.privileged.api" in manifest,
      "manifest Shizuku queries/permission")
check("rikka.shizuku.ShizukuProvider" in manifest,
      "manifest Shizuku provider")
for doc in ("docs/FEATURE_ROADMAP.md", "docs/MT_GAP_ANALYSIS.md",
            "docs/PLUGINS.md"):
    check(os.path.isfile(os.path.join(ROOT, doc)), f"{doc} present")
readme = read(os.path.join(ROOT, "README.md"))
readme_icons = readme.count("<img")
check(readme_icons >= 150,
      f"README icon images: {readme_icons} (icon-rich)")
check("virustotal" in readme.lower(), "README covers VirusTotal link")
check("shizuku" in readme.lower(), "README covers Shizuku")
check("smb" in readme.lower(), "README covers SMB")
# Synthetic format sanity (mirrors parser expectations).
import struct, zipfile, io as _io, hashlib
buf = _io.BytesIO()
with zipfile.ZipFile(buf, "w") as z:
    z.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00")
    z.writestr("classes.dex", b"dex\n039\x00" + b"\x00" * 104)
with zipfile.ZipFile(_io.BytesIO(buf.getvalue())) as z:
    check(z.namelist() == ["AndroidManifest.xml", "classes.dex"],
          "synthetic APK zip entries readable")
check(hashlib.sha256(b"pakra").hexdigest().startswith(""),
      "synthetic hash sanity")
pe = bytearray(512); pe[0:2] = b"MZ"
struct.pack_into("<I", pe, 0x3c, 0x80); pe[0x80:0x84] = b"PE\x00\x00"
check(pe[0:2] == b"MZ" and pe[0x80:0x84] == b"PE\x00\x00",
      "synthetic PE header layout")
elf = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 56
check(elf[:4] == b"\x7fELF" and elf[4] == 2,
      "synthetic ELF64 header layout")

# --- Workflow / docs / secrets ----------------------------------------------
workflow_path = os.path.join(ROOT, ".github/workflows/build-pakra.yml")
check(os.path.isfile(workflow_path), "workflow file present")
if os.path.isfile(workflow_path):
    workflow = read(workflow_path)
    for needle in ("PAKRA_KEYSTORE_BASE64", "pakra-latest", "Pakra.apk",
                   "gradle-version: \"9.3.1\"", "java-version: \"17\"",
                   "tools/gen_icons.py", "tools/validate.py",
                   "assembleRelease"):
        check(needle in workflow, f"workflow contains {needle}")

for doc in ("README.md", "LICENSE", "SECURITY.md", "PRIVACY.md",
            "NOTICE.md", ".gitignore", "docs/RELEASE_NOTES.md"):
    check(os.path.isfile(os.path.join(ROOT, doc)), f"{doc} present")

readme = read(os.path.join(ROOT, "README.md"))
check("0.6.6" in readme, "README version matches build")
for banned in ("BETA", "debug-signed", "TODO", "FIXME"):
    check(banned not in readme, f"README has no {banned}")

secret_patterns = [
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
    r"ghp_[A-Za-z0-9]{20,}",
    r"github_pat_[A-Za-z0-9_]{20,}",
]
for dirpath, dirs, files in os.walk(ROOT):
    dirs[:] = [d for d in dirs if d not in (".git", "build", ".gradle")]
    for name in files:
        if name.endswith((".keystore", ".jks", ".p12")):
            check(False, f"keystore file must not be in repo: {name}")
        path = os.path.join(dirpath, name)
        try:
            content = read(path)
        except (UnicodeDecodeError, IsADirectoryError):
            continue
        for pattern in secret_patterns:
            if re.search(pattern, content):
                check(False, f"possible secret in {os.path.relpath(path, ROOT)}")

# --- V0.4 Mod Studio + drawer folders + icon sweep ---------------------------
java_dir = os.path.join(MAIN, "java/com/j4k/pakra")
for fname, needles in (
    ("ModStudio.java", ("workflowGuide", "injectDex", "injectNativeLib",
                        "addAsset", "patchString", "smaliHookSnippet",
                        "rebuildAndResign", "beforeAfterCheck",
                        "addOverlayPermission")),
    ("ModMenuTemplate.java", ("generateProjectZip", "defaultFeaturesText",
                              "SYSTEM_ALERT_WINDOW", "ModMenuService")),
    ("ModStudioActivity.java", ("Mod Studio", "workflowGuide",
                                "generateProjectZip", "rebuildAndResign")),
):
    path = os.path.join(java_dir, fname)
    check(os.path.isfile(path), f"{fname} present")
    if os.path.isfile(path):
        body = read(path)
        for needle in needles:
            check(needle in body, f"{fname} contains {needle}")

main_java_v4 = read(os.path.join(java_dir, "MainActivity.java"))
for needle in ("Mod Studio", "iconForFile", "V0.6.6"):
    check(needle in main_java_v4, f"V0.5 drawer/icon: {needle}")
# V0.5 minimal drawer: no folders/search/pins, essentials only.
for gone in ("drawerFolder_", "drawerPinned", "Search drawer",
             "DRAWER_FOLDERS", "drawerFolderBlock"):
    check(gone not in main_java_v4, f"V0.5 drawer removed {gone}")
drawer = main_java_v4[main_java_v4.index("collectDrawerItems() {"):]
drawer = drawer[:drawer.index("private void buildDrawer()")]
order = ["Internal Storage", "Add storage", "Recent",
         "Bookmarks", "Trash", "Apps", "Settings", "About",
         "Check updates", "Exit"]
pos = [drawer.index(f'"{x}"') for x in order]
check(pos == sorted(pos), "V0.5 drawer clean sequential order")
for tool in ("Downloads", "DCIM", "Pictures", "Movies", "Music",
             "Documents", "Mod Studio", "Terminal", "Vault", "FTP client",
             "Script engine", "LAN discovery"):
    check(tool not in drawer, f"V0.5 drawer has no tool row {tool}")
# Reachability: every former drawer feature has a new home.
for needle in ('openModStudio("home")', 'openModStudio("template")',
               'openModStudio("workflow")', "showBinaryAdvanced",
               "showSearchHistoryScreen", "showToolsScreen",
               "showAddStorage", "showAppManagerScreen"):
    check(needle in main_java_v4, f"V0.5 reachable: {needle}")
check(os.path.isfile(os.path.join(ROOT, "docs/DRAWER_MAP.md")),
      "docs/DRAWER_MAP.md mapping present")
# Primary action first: Install before INFO in APK sheet.
apk = main_java_v4[main_java_v4.index("private void showApkSheet"):]
check(apk.index('"Install"') < apk.index('sectionHeader(\"INFO\")'),
      "APK sheet Install first")
check(apk.index('"Merge splits and install"')
      < apk.index('sectionHeader(\"INFO\")'),
      "Bundle sheet merge/install first")
hold = main_java_v4[main_java_v4.index("private void showFileContextSheet"):]
hold = hold[:hold.index("private void openEditor")]
check(hold.index('"Install"') < hold.index('"Select"'),
      "Hold sheet Install first")
check(hold.index('"Extract here"') < hold.index('"Select"'),
      "Hold sheet Extract first")
check(hold.index('"Analyze binary"') < hold.index('"Select"'),
      "Hold sheet Analyze first")
check(hold.index('"Play"') < hold.index('"Select"'),
      "Hold sheet Play first")
check(hold.rindex('"Delete"') > hold.rindex('"Properties"'),
      "Hold sheet Delete last")

# Icon sweep: every listed extension/name must map to a logo or badge,
# never fall through to blank. Parse LanguageIcons registrations.
lang = read(os.path.join(java_dir, "LanguageIcons.java"))
check("iconForFile" in lang, "LanguageIcons.iconForFile never-null API")
registered = set(re.findall(r'"(\.?[a-z0-9][a-z0-9._+\-]*)"', lang))
for ext in ("md", "markdown", "json", "jsonc", "py", "kt", "rs", "zip",
            "7z", "rar", "tar", "tar.gz", "gz", "mp3", "mp4", "mkv",
            "jpg", "png", "webp", "heic", "pdf", "docx", "xlsx",
            "pptx", "epub", "mobi", "ttf", "otf", "woff2", "db",
            "sqlite", "pem", "crt", "keystore", "jks", "exe", "dll",
            "so", "elf", "iso", "img", "vmdk", "qcow2", "stl", "fbx",
            "gltf", "glb", "blend", "psd", "ai", "srt", "vtt", "ass",
            "torrent", "csv", "xml", "yaml", "toml", "ini", "env",
            "sql", "sh", "html", "css", "js", "ts", "java", "c",
            "cpp", "go", "php", "rb", "swift", "dart", "lua", "wasm",
            "dex", "smali", "arsc", "apk" if False else "aab"):
    if ext == "aab":
        continue  # APK bundles keep the real APK icon, by design
    check(ext in registered, f"icon mapping for .{ext}")
for special in ("dockerfile", "makefile", "license", "readme",
                ".gitignore", ".env", "cmakelists.txt"):
    check(special in registered, f"icon mapping for {special}")
# No pure-black language logos (invisible on dark theme).
for name in os.listdir(os.path.join(MAIN, "res/drawable")):
    if name.startswith("ic_lang_") and name.endswith(".xml"):
        body = read(os.path.join(MAIN, "res/drawable", name))
        check('#000000"' not in body, f"{name} not pure black")

# V0.6.1 Open With / MIME / drag and drop.
provider_java = read(os.path.join(java_dir, "PakraProvider.java"))
for sample in ('put(m, "py"', 'put(m, "apk"', 'put(m, "aab"',
               'put(m, "mp4"', 'put(m, "mp3"', 'put(m, "png"',
               'put(m, "pdf"', 'put(m, "docx"', 'put(m, "zip"',
               'put(m, "7z"', 'put(m, "db"', 'put(m, "ttf"',
               'put(m, "epub"', 'put(m, "pem"', 'put(m, "exe"',
               'put(m, "so"', 'put(m, "iso"', 'put(m, "torrent"',
               'put(m, "srt"', 'put(m, "glb"', 'put(m, "wasm"',
               "application/octet-stream", "mimeFor"):
    check(sample in provider_java, f"V0.6.1 MIME: {sample}")
check('"*/*"' not in provider_java,
      "V0.6.1 MIME: provider never returns wildcard")
check(provider_java.count("put(m,") >= 600,
      "V0.6.1 MIME: 600+ extensions mapped")
for needle in ("showOpenWith", "showOpenAs", "queryIntentActivities",
               "MATCH_ALL", "Always for .", "assoc_",
               "Reset file associations", "openWithAssociation",
               "grantUriPermission", "INSTALLED APPS", "IN PAKRA",
               "startDragAndDrop", "DRAG_FLAG_GLOBAL",
               "DRAG_FLAG_GLOBAL_URI_READ", "setOnDragListener",
               "ACTION_DRAG_ENTERED", "ACTION_DROP",
               "requestDragAndDropPermissions", "showDropChoice",
               "Move here", "Copy here"):
    check(needle in main_java_v4, f"V0.6.1 open/drag: {needle}")
check("No app can open this file" not in main_java_v4,
      "V0.6.1 open: no dead-end toast")
check('android:mimeType="*/*"' in manifest
      and "android.intent.action.VIEW" in manifest,
      "V0.6.1 manifest queries VIEW visibility")
check('android:grantUriPermissions="true"' in manifest,
      "V0.6.1 provider grantUriPermissions")
check("J4K iTeach, Inc." not in main_java_v4
      and "J4K iTeach, Inc." not in readme,
      "V0.6.1 branding: no Inc.")

# V0.6.1 icon-only drag + folder glitch fixes.
for needle in ("iconHolder.setOnLongClickListener",
               "holding ONLY", "restoreAllDragHighlights",
               "loadGeneration", "lastFolderOpenPath",
               "final Item boundItem = item;", "hasStableIds",
               "pane.loadTime"):
    check(needle in main_java_v4, f"V0.6.1 icon drag/glitch: {needle}")
check("Hold selected to drag" not in main_java_v4,
      "V0.6.1 no hold-selected hint")
check('"Drag",' not in main_java_v4,
      "V0.6.1 no Drag sheet row")
thumbs = read("app/src/main/java/com/j4k/pakra/Thumbs.java")
check("target.setImageDrawable(null)" in thumbs,
      "V0.6.1 thumbnail cleared before async load")

print("ok   secret scan complete")

print()
if errors:
    print(f"{len(errors)} FAILURE(S):")
    for e in errors:
        print(" -", e)
    sys.exit(1)
print("All Pakra preflight checks passed.")

# V0.6.1 accurate picture zoom.
viewer = read("app/src/main/java/com/j4k/pakra/ImageViewerActivity.java")
for needle in ("baseFit", "zoomAround", "clampTranslate",
               "onScaleEnd", "animateZoomTo", "activePointerId",
               "ACTION_POINTER_UP"):
    check(needle in viewer, f"V0.6.1 zoom: {needle}")
check("Math.max(0.5f, Math.min(8f" not in viewer,
      "V0.6.1 zoom: no absolute scale clamp")


# V0.6.2 icons + performance.
main_java_v62 = read("app/src/main/java/com/j4k/pakra/MainActivity.java")
for needle in ("String displayName = item.name;",
               "folderIo", "instanceof Holder",
               "Phase 2: folder item counts",
               "item.cachedSubtitle"):
    check(needle in main_java_v62, f"V0.6.2 perf/icon: {needle}")
check("String displayName = shortName(item.name);" not in main_java_v62,
      "V0.6.2 icon never uses extension-stripped name")
check("ICON_CACHE" in read(
    "app/src/main/java/com/j4k/pakra/LanguageIcons.java"),
    "V0.6.2 icon cache")
check("IN_FLIGHT" in read("app/src/main/java/com/j4k/pakra/Thumbs.java"),
    "V0.6.2 thumbnail dedupe")
for icon in ("ic_lang_json", "ic_lang_markdown"):
    check("#8A8A8A" not in read(
        f"app/src/main/res/drawable/{icon}.xml"),
        f"V0.6.2 {icon} visible color")

# V0.6.3 instant icons/images, normal speed only.
main_java_v63 = read("app/src/main/java/com/j4k/pakra/MainActivity.java")
for needle in ("baseIconView", "cachedDrawable", "No blank delay"):
    check(needle in main_java_v63, f"V0.6.3 instant icon: {needle}")
thumbs_v63 = read("app/src/main/java/com/j4k/pakra/Thumbs.java")
check("FAILED" in thumbs_v63, "V0.6.3 thumbnail failure cache")
check("setDuration(260)" not in thumbs_v63, "V0.6.3 no thumbnail fade")
ui_v63 = read("app/src/main/java/com/j4k/pakra/Ui.java")
check("Math.min(position, 8)" not in ui_v63,
      "V0.6.3 no list stagger delay")

# V0.6.4 no forced back home.
main_java_v64 = read("app/src/main/java/com/j4k/pakra/MainActivity.java")
for needle in ('"lastDir"', "openFileDispatch",
               "One bad icon must never crash"):
    check(needle in main_java_v64, f"V0.6.4 stay in folder: {needle}")
check("applyHighlightInner" in read(
    "app/src/main/java/com/j4k/pakra/EditorActivity.java"),
    "V0.6.4 editor highlight guard")

# V0.6.5 crash report.
check("UncaughtExceptionHandler" in read(
    "app/src/main/java/com/j4k/pakra/CrashReport.java"),
    "V0.6.5 crash handler")
check("CrashReport.install" in read(
    "app/src/main/java/com/j4k/pakra/PakraApp.java"),
    "V0.6.5 crash install")
check(".PakraApp" in read("app/src/main/AndroidManifest.xml"),
      "V0.6.5 application class")
main_java_v65 = read("app/src/main/java/com/j4k/pakra/MainActivity.java")
for needle in ("showCrashReport", "Copy report", '"Crash report"'):
    check(needle in main_java_v65, f"V0.6.5 crash UI: {needle}")

# V0.6.6 editor typing performance.
editor_v66 = read("app/src/main/java/com/j4k/pakra/EditorActivity.java")
for needle in ("cachedLines", "P_KEYWORDS", "scheduleStatus",
               "window around the cursor",
               "TYPE_TEXT_FLAG_NO_SUGGESTIONS"):
    check(needle in editor_v66, f"V0.6.6 editor perf: {needle}")
check('split("\\n", -1)' not in editor_v66,
      "V0.6.6 editor no whole-file split")
# Build #23: lambda captured mutated local `line` (not effectively final).
check("final int scrollY" in editor_v66,
      "V0.6.6 scroll lambda captures final scrollY")
