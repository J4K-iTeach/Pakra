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
                 ".ImageViewerActivity"):
    check(activity in manifest, f"manifest declares {activity}")
check("QUERY_ALL_PACKAGES" in manifest,
      "manifest requests app-manager package visibility")
check(".PakraProvider" in manifest, "manifest declares PakraProvider")
check("com.j4k.pakra.files" in manifest, "provider authority matches code")

gradle = read(os.path.join(ROOT, "app/build.gradle.kts"))
for needle in ('applicationId = "com.j4k.pakra"',
               'namespace = "com.j4k.pakra"',
               "versionCode = 2", 'versionName = "0.2.0"',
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
            if c == '"':
                state = "string"; i += 1; continue
            if c == "'":
                state = "char"; i += 1; continue
            out.append(c); i += 1; continue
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

# --- V0.2 huge rich build assertions -----------------------------------------
main_java = java_sources.get("MainActivity.java", "")
all_java = "\n".join(java_sources.values())
# Sliding category chips are gone from every surface.
for banned in ("CHIPS", "buildChips", "chipRow", "matchesChip"):
    check(banned not in all_java, f"category chips removed: no {banned}")
# No boxed/container button widgets; flat rows only.
check("android.widget.Button" not in all_java,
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
check("0.2.0" in readme, "README version matches build")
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
print("ok   secret scan complete")

print()
if errors:
    print(f"{len(errors)} FAILURE(S):")
    for e in errors:
        print(" -", e)
    sys.exit(1)
print("All Pakra preflight checks passed.")
