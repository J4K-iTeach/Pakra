package com.j4k.pakra;

import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

/**
 * Automatic coding-language file icons.
 *
 * Detection is by special filename first, then by extension. The glyphs
 * are real language logos from Simple Icons (CC0 1.0), fetched by
 * tools/fetch_language_icons.py into res/drawable/ic_lang_*.xml with
 * provenance headers. Languages without a fetched logo, and unknown
 * types, fall back to a colored extension badge (see Badge).
 *
 * Two registries: BY_EXT/BY_NAME are code, config and text formats
 * (forFile/isCode language detection); FILE_EXT/FILE_NAME are every
 * other file format (archives, media, documents, databases, disk
 * images, games, ...). iconForFile() consults both and never returns
 * null, so every file gets a proper icon or badge. APK/AAB/APKS/XAPK
 * are deliberately not registered: the caller shows the real APK icon
 * for those before falling back to iconForFile().
 *
 * Logo fills are recolored to mid-tones visible on both the dark
 * (#171114) and light (#FFFBF2) themes; see tools/fetch_language_icons.py.
 * Badge backgrounds are dark enough for their white label text.
 */
public final class LanguageIcons {

    public static final class Badge {
        public final int drawable;   // 0 when badge text is used
        public final String label;   // short badge text, may be null
        public final int color;      // badge background color
        public final String language;

        Badge(int drawable, String label, int color, String language) {
            this.drawable = drawable;
            this.label = label;
            this.color = color;
            this.language = language;
        }
    }

    private static final Map<String, Badge> BY_EXT = new HashMap<>();
    private static final Map<String, Badge> BY_NAME = new HashMap<>();
    private static final Map<String, Badge> FILE_EXT = new HashMap<>();
    private static final Map<String, Badge> FILE_NAME = new HashMap<>();

    private static void ext(int drawable, int color, String language,
                            String... extensions) {
        Badge b = new Badge(drawable, null, color, language);
        for (String e : extensions) BY_EXT.put(e, b);
    }

    private static void badge(String label, int color, String language,
                              String... extensions) {
        Badge b = new Badge(0, label, color, language);
        for (String e : extensions) BY_EXT.put(e, b);
    }

    private static void name(int drawable, int color, String language,
                             String... names) {
        Badge b = new Badge(drawable, null, color, language);
        for (String n : names) BY_NAME.put(n, b);
    }

    /** Badge for a special filename that has no fetched logo. */
    private static void nameBadge(String label, int color, String language,
                                  String... names) {
        Badge b = new Badge(0, label, color, language);
        for (String n : names) BY_NAME.put(n, b);
    }

    /** Badge for a non-code file format (icon only, not isCode). */
    private static void fileBadge(String label, int color, String language,
                                  String... extensions) {
        Badge b = new Badge(0, label, color, language);
        for (String e : extensions) FILE_EXT.put(e, b);
    }

    /** Badge for a non-code special filename (icon only, not isCode). */
    private static void fileNameBadge(String label, int color,
                                      String language, String... names) {
        Badge b = new Badge(0, label, color, language);
        for (String n : names) FILE_NAME.put(n, b);
    }

    static {
        // Fetched real logos (Simple Icons).
        ext(R.drawable.ic_lang_python, 0xFF3776AB, "Python", "py", "pyw", "pyi", "pyx", "rpy", "gyp", "gypi", "snakefile", "wsgi");
        ext(R.drawable.ic_lang_javascript, 0xFFA39314, "JavaScript", "js", "mjs", "cjs", "es6", "pac");
        ext(R.drawable.ic_lang_typescript, 0xFF3178C6, "TypeScript", "ts", "mts", "cts");
        ext(R.drawable.ic_lang_react, 0xFF469DB5, "React", "jsx", "tsx");
        ext(R.drawable.ic_lang_openjdk, 0xFFD97706, "Java", "java", "jsp", "jsh");
        ext(R.drawable.ic_lang_kotlin, 0xFF7F52FF, "Kotlin", "kt", "kts", "ktm");
        ext(R.drawable.ic_lang_c, 0xFF8592A1, "C", "c", "h", "cats", "idc");
        ext(R.drawable.ic_lang_cplusplus, 0xFF1265A3, "C++", "cpp", "cxx", "cc", "c++", "hpp", "hh", "hxx", "h++", "tpp", "inl", "cu", "cuh");
        ext(R.drawable.ic_lang_dotnet, 0xFF6644D9, "C# / .NET", "cs", "csx", "fs", "fsx", "vb", "vbs", "xaml", "csproj", "fsproj", "sln", "razor", "cshtml");
        ext(R.drawable.ic_lang_go, 0xFF009DC5, "Go", "go", "mod", "work");
        ext(R.drawable.ic_lang_rust, 0xFFB87333, "Rust", "rs", "rlib");
        ext(R.drawable.ic_lang_php, 0xFF777BB4, "PHP", "php", "php3", "php4", "php5", "phps", "phtml", "blade.php");
        ext(R.drawable.ic_lang_ruby, 0xFFCC342D, "Ruby", "rb", "ru", "rake", "gemspec", "erb", "rhtml", "jbuilder");
        ext(R.drawable.ic_lang_swift, 0xFFF05138, "Swift", "swift");
        ext(R.drawable.ic_lang_dart, 0xFF0175C2, "Dart", "dart");
        ext(R.drawable.ic_lang_html5, 0xFFE34F26, "HTML", "html", "htm", "xhtml", "shtml", "hta", "ejs", "hbs", "handlebars", "mustache", "twig", "jinja", "jinja2", "j2");
        ext(R.drawable.ic_lang_css, 0xFF7A4EA6, "CSS", "css");
        ext(R.drawable.ic_lang_sass, 0xFFCC6699, "Sass / SCSS", "scss", "sass", "less", "styl", "stylus");
        ext(R.drawable.ic_lang_json, 0xFFE8A33D, "JSON", "json", "jsonc", "json5", "geojson", "webmanifest", "ipynb", "har");
        ext(R.drawable.ic_lang_xml, 0xFF0864AF, "XML", "xml", "xsd", "xsl", "xslt", "svg", "plist", "storyboard", "xib", "axml", "resx", "wsdl", "rss", "atom", "opml");
        ext(R.drawable.ic_lang_yaml, 0xFFCB171E, "YAML", "yaml", "yml");
        ext(R.drawable.ic_lang_toml, 0xFF9F4728, "TOML", "toml");
        ext(R.drawable.ic_lang_mysql, 0xFF4479A1, "SQL", "sql", "ddl", "dml", "pgsql", "mysql");
        ext(R.drawable.ic_lang_sqlite, 0xFF0F80CC, "SQLite", "db", "sqlite", "sqlite3", "db3");
        ext(R.drawable.ic_lang_postgresql, 0xFF4169E1, "PostgreSQL", "psql", "pg");
        ext(R.drawable.ic_lang_mongodb, 0xFF47A248, "MongoDB", "bson", "mongo");
        ext(R.drawable.ic_lang_gnubash, 0xFF4CA524, "Shell", "sh", "bash", "zsh", "ksh", "fish", "command", "tool");
        ext(R.drawable.ic_lang_lua, 0xFF5A67D8, "Lua", "lua", "luau");
        ext(R.drawable.ic_lang_perl, 0xFF0073A1, "Perl", "pl", "pm", "perl", "pod", "t");
        ext(R.drawable.ic_lang_r, 0xFF276DC3, "R", "r", "rdata", "rds", "rda", "rmd", "qmd");
        ext(R.drawable.ic_lang_scala, 0xFFDC322F, "Scala", "scala", "sc", "sbt");
        ext(R.drawable.ic_lang_haskell, 0xFF675A8C, "Haskell", "hs", "lhs", "hsc", "cabal");
        ext(R.drawable.ic_lang_elixir, 0xFF8847B9, "Elixir", "ex", "exs", "eex", "heex", "leex");
        ext(R.drawable.ic_lang_erlang, 0xFFB52850, "Erlang", "erl", "hrl", "escript");
        ext(R.drawable.ic_lang_clojure, 0xFF5881D8, "Clojure", "clj", "cljs", "cljc", "edn");
        ext(R.drawable.ic_lang_apachegroovy, 0xFF4298B8, "Groovy", "groovy", "gvy", "gy", "gsh", "gradle");
        ext(R.drawable.ic_lang_gradle, 0xFF17809E, "Gradle", "gradle.kts");
        ext(R.drawable.ic_lang_markdown, 0xFF4A90D9, "Markdown", "md", "markdown", "mdown", "mkd", "mdx", "rst", "adoc", "asciidoc", "org", "tex", "latex", "bib");
        ext(R.drawable.ic_lang_vuedotjs, 0xFF43A378, "Vue", "vue");
        ext(R.drawable.ic_lang_svelte, 0xFFFF3E00, "Svelte", "svelte");
        ext(R.drawable.ic_lang_android, 0xFF2EA563, "Android / Smali / DEX", "smali", "dex", "odex", "oat", "vdex", "art", "arsc");
        ext(R.drawable.ic_lang_docker, 0xFF2496ED, "Docker", "dockerfile", "dockerignore");
        ext(R.drawable.ic_lang_git, 0xFFF03C2E, "Git", "gitignore", "gitattributes", "gitmodules", "patch", "diff");
        ext(R.drawable.ic_lang_npm, 0xFFCB3837, "npm", "npmrc", "npmignore");
        ext(R.drawable.ic_lang_deno, 0xFF7FB069, "Deno", "deno");
        ext(R.drawable.ic_lang_bun, 0xFFB7791F, "Bun", "bun");
        ext(R.drawable.ic_lang_flutter, 0xFF1664A3, "Flutter", "flutter");
        ext(R.drawable.ic_lang_angular, 0xFFDD0031, "Angular", "component.ts", "module.ts", "service.ts");
        ext(R.drawable.ic_lang_laravel, 0xFFFF2D20, "Laravel", "laravel");
        ext(R.drawable.ic_lang_django, 0xFF2F9E6E, "Django", "django");
        ext(R.drawable.ic_lang_spring, 0xFF62A139, "Spring", "spring");
        ext(R.drawable.ic_lang_unity, 0xFF757575, "Unity", "unity", "prefab", "asset", "meta");
        ext(R.drawable.ic_lang_godotengine, 0xFF478CBF, "Godot", "gd", "tscn", "tres", "godot");
        ext(R.drawable.ic_lang_linux, 0xFFB38D1A, "Linux / native", "so", "ko", "elf", "bin", "run", "appimage", "deb", "rpm");
        ext(R.drawable.ic_lang_apple, 0xFFA8B0B8, "Apple", "m", "mm", "dylib", "ipa", "app", "xcconfig", "entitlements");
        ext(R.drawable.ic_lang_androidstudio, 0xFF2EA563, "Android Studio", "iml", "ipr", "iws");

        // Badge fallback languages (correct name + brand-ish color).
        badge("PS", 0xFF1565C0, "PowerShell", "ps1", "psm1", "psd1", "bat", "cmd", "btm");
        badge("ASM", 0xFF6E4C13, "Assembly", "asm", "s", "nasm", "gas", "masm");
        badge("JL", 0xFF7B1FA2, "Julia", "jl");
        badge("NIM", 0xFF827717, "Nim", "nim", "nims", "nimble");
        badge("ZIG", 0xFFBF360C, "Zig", "zig", "zon");
        badge("V", 0xFF1565C0, "V", "v", "vsh");
        badge("D", 0xFFB03931, "D", "d", "di");
        badge("OC", 0xFFBF360C, "OCaml", "ml", "mli", "mly", "mll");
        badge("FS#", 0xFF01579B, "F#", "fsharp");
        badge("SOL", 0xFF363636, "Solidity", "sol");
        badge("MOVE", 0xFF546E7A, "Move", "move");
        badge("CRY", 0xFF263238, "Crystal", "cr", "ecr");
        badge("FOR", 0xFF734F96, "Fortran", "f", "for", "f90", "f95", "f03", "f08");
        badge("COB", 0xFF005CA5, "COBOL", "cob", "cbl", "cpy");
        badge("PAS", 0xFF33691E, "Pascal", "pas", "pp", "inc", "dpr", "dfm");
        badge("ADA", 0xFF00695C, "Ada", "adb", "ads", "ada");
        badge("LISP", 0xFF00695C, "Lisp", "lisp", "lsp", "cl", "el", "scm", "rkt", "ss");
        badge("PRO", 0xFF74283C, "Prolog", "prolog", "pro", "P");
        badge("VHDL", 0xFF455A64, "VHDL / Verilog", "vhd", "vhdl", "sv", "svh", "vlog");
        badge("MAT", 0xFF01579B, "MATLAB / Octave", "matlab", "mex");
        badge("SAS", 0xFF0766D1, "SAS / Stata", "sas", "do", "ado");
        badge("AWK", 0xFF2E7D32, "AWK / sed", "awk", "sed");
        badge("TCL", 0xFF546E7A, "Tcl", "tcl", "tk", "wish");
        badge("INI", 0xFF455A64, "Config", "ini", "cfg", "conf", "config", "properties", "props", "editorconfig", "reg", "inf", "url", "desktop", "service", "timer", "socket", "mount", "automount", "path", "slice", "scope", "nss");
        badge("TXT", 0xFF546E7A, "Text", "txt", "text", "log", "license", "notice", "authors", "changelog", "readme", "todo", "nfo", "diz");
        badge("CSV", 0xFF217346, "CSV / TSV", "csv", "tsv", "psv", "ssv");
        badge("GLSL", 0xFF1565C0, "Shader", "glsl", "vert", "frag", "geom", "tesc", "tese", "comp", "hlsl", "cg", "shader", "wgsl", "metal");
        badge("PROTO", 0xFF5D4037, "Protocol Buffers", "proto", "thrift", "graphql", "gql", "graphqls", "prisma", "avsc", "capnp");
        badge("REGEX", 0xFF4A148C, "Regex / grammar", "regex", "g4", "pegjs", "yacc", "lex", "l", "y");
        badge("ASM", 0xFF6E4C13, "Bytecode", "class", "jar", "war", "ear", "wasm", "wat", "pyc", "pyo", "beam", "ez", "luac", "o", "a", "lib", "dll", "exe", "com", "msi", "dmg", "pkg");
        badge("FONT", 0xFF6A1B4D, "Font", "ttf", "otf", "woff", "woff2", "eot", "fon", "ttc", "dfont", "pfb");
        badge("3D", 0xFF006064, "3D model", "obj", "stl", "fbx", "gltf", "glb", "blend", "max", "ma", "mb", "3ds", "dae", "ply", "usdz", "step", "stp", "iges", "igs", "dwg", "dxf");

        // More code languages / config (badge fallback).
        badge("ASTRO", 0xFF6D28D9, "Astro", "astro");
        badge("HAXE", 0xFFBF360C, "Haxe", "hx", "hxsl");
        badge("GLEAM", 0xFFAD1457, "Gleam", "gleam");
        badge("RES", 0xFFC62828, "ReScript", "res", "resi");
        badge("PURS", 0xFF37474F, "PureScript", "purs");
        badge("IDRIS", 0xFF4527A0, "Idris", "idr", "idr2", "lidr");
        badge("AGDA", 0xFF01579B, "Agda", "agda", "lagda");
        badge("LEAN", 0xFF1A237E, "Lean", "lean");
        badge("NIX", 0xFF2F6690, "Nix", "nix");
        badge("DHALL", 0xFF4527A0, "Dhall", "dhall");
        badge("JSNET", 0xFF01579B, "Jsonnet", "jsonnet", "libsonnet");
        badge("TF", 0xFF6A1B9A, "Terraform / HCL",
                "hcl", "tf", "tfvars", "tfstate", "nomad", "consul");
        badge("BICEP", 0xFF0D47A1, "Bicep", "bicep");
        badge("PUG", 0xFF6D4C41, "Pug", "pug", "jade");
        badge("LIQ", 0xFF00695C, "Liquid", "liquid");
        badge("NJK", 0xFF1B5E20, "Nunjucks", "njk", "nunjucks");
        badge("ODIN", 0xFF0D47A1, "Odin", "odin");
        badge("ENV", 0xFF827717, "Environment", "env");
        badge("LOCK", 0xFF5D4037, "Lockfile", "lock");
        badge("HASH", 0xFF455A64, "Checksum",
                "sum", "sha1", "sha256", "sha512", "md5", "sfv");
        badge("CERT", 0xFF00695C, "Certificate",
                "pem", "crt", "cer", "p7b", "p7c");
        badge("KEY", 0xFFAD1457, "Key / signature",
                "key", "pub", "sig", "asc", "gpg", "pgp", "ppk");
        badge("VPN", 0xFF006064, "OpenVPN config", "ovpn");
        badge("DTS", 0xFF1565C0, "TypeScript declarations", "d.ts");
        ext(R.drawable.ic_lang_javascript, 0xFFA39314, "JavaScript", "min.js");
        ext(R.drawable.ic_lang_css, 0xFF7A4EA6, "CSS", "min.css");

        // ---- Non-code file formats (iconForFile only, never isCode) ----
        // Archives. APK/AAB/APKS/XAPK stay unregistered (real APK icon).
        fileBadge("ZIP", 0xFFBF360C, "ZIP archive", "zip", "zipx");
        fileBadge("7Z", 0xFF37474F, "7-Zip archive", "7z");
        fileBadge("RAR", 0xFF6A1B4D, "RAR archive", "rar");
        fileBadge("TAR", 0xFF6D4C41, "Tar archive",
                "tar", "tar.gz", "tar.bz2", "tar.xz", "tar.zst",
                "tar.lz4", "tar.lzma");
        fileBadge("GZ", 0xFF455A64, "gzip archive", "gz", "tgz", "z");
        fileBadge("BZ2", 0xFF006064, "bzip2 archive", "bz2", "tbz2", "tbz");
        fileBadge("XZ", 0xFF4527A0, "XZ archive", "xz", "txz", "lzma");
        fileBadge("ZST", 0xFF1A237E, "Zstandard archive", "zst", "tzst");
        fileBadge("LZ4", 0xFF01579B, "LZ4 archive", "lz4", "lzo");
        fileBadge("CAB", 0xFF0D47A1, "Cabinet archive", "cab");
        fileBadge("ARJ", 0xFF4E342E, "Archive",
                "arj", "lha", "lzh", "ace", "zoo", "arc", "rz", "001");
        fileBadge("NUGET", 0xFF004880, "NuGet package", "nupkg");
        fileBadge("WHL", 0xFF01579B, "Python wheel", "whl", "egg");
        fileBadge("GEM", 0xFFB71C1C, "Ruby gem", "gem");
        fileBadge("CRATE", 0xFF6D4C41, "Rust crate", "crate");
        fileBadge("VSIX", 0xFF4527A0, "VS Code extension", "vsix");
        fileBadge("CRX", 0xFF1B5E20, "Chrome extension", "crx");
        fileBadge("XPI", 0xFFBF360C, "Firefox add-on", "xpi");

        // Audio.
        fileBadge("MP3", 0xFFC62828, "MP3 audio", "mp3");
        fileBadge("WAV", 0xFFAD1457, "WAV audio", "wav", "wave");
        fileBadge("FLAC", 0xFF6A1B4D, "FLAC audio", "flac");
        fileBadge("OGG", 0xFF4527A0, "Ogg audio", "ogg", "oga", "spx");
        fileBadge("M4A", 0xFF7B1FA2, "M4A audio", "m4a", "m4b", "m4p");
        fileBadge("AAC", 0xFF512DA8, "AAC audio", "aac");
        fileBadge("OPUS", 0xFF303F9F, "Opus audio", "opus");
        fileBadge("WMA", 0xFF1565C0, "WMA audio", "wma");
        fileBadge("MIDI", 0xFF00695C, "MIDI", "mid", "midi", "kar");
        fileBadge("AMR", 0xFF2E7D32, "AMR audio", "amr", "awb");
        fileBadge("AIFF", 0xFF33691E, "AIFF audio", "aif", "aiff", "aifc");
        fileBadge("APE", 0xFF827717, "Monkey's Audio", "ape");
        fileBadge("DSD", 0xFF5D4037, "DSD audio", "dsf", "dff");
        fileBadge("MKA", 0xFF37474F, "Matroska audio", "mka");
        fileBadge("AU", 0xFF6D4C41, "Audio", "au", "snd", "voc", "ra", "ram");

        // Video. (.ts stays TypeScript; MPEG-TS uses .m2ts here.)
        fileBadge("MP4", 0xFF6A1B9A, "MP4 video", "mp4", "m4v");
        fileBadge("MKV", 0xFF4527A0, "Matroska video", "mkv", "mk3d");
        fileBadge("AVI", 0xFF1565C0, "AVI video", "avi", "divx");
        fileBadge("MOV", 0xFF006064, "QuickTime video", "mov", "qt");
        fileBadge("WEBM", 0xFF00695C, "WebM video", "webm");
        fileBadge("FLV", 0xFFBF360C, "Flash video", "flv", "f4v", "swf");
        fileBadge("WMV", 0xFF0D47A1, "WMV video", "wmv", "asf");
        fileBadge("MPEG", 0xFF7B1FA2, "MPEG video", "mpg", "mpeg", "mpe", "vob");
        fileBadge("3GP", 0xFF2E7D32, "3GP video", "3gp", "3gpp", "3g2");
        fileBadge("M2TS", 0xFF37474F, "MPEG-TS video", "m2ts"); // .mts stays TypeScript
        fileBadge("OGV", 0xFFAD1457, "Ogg video", "ogv", "ogx");
        fileBadge("RM", 0xFFB71C1C, "RealMedia video", "rm", "rmvb");

        // Images and design. (.svg stays XML; .fig is Figma, not MATLAB.)
        fileBadge("JPG", 0xFF1565C0, "JPEG image", "jpg", "jpeg", "jfif", "jpe");
        fileBadge("PNG", 0xFF0277BD, "PNG image", "png", "apng");
        fileBadge("GIF", 0xFF6A1B9A, "GIF image", "gif", "gifv");
        fileBadge("WEBP", 0xFF00695C, "WebP image", "webp");
        fileBadge("BMP", 0xFF455A64, "BMP image", "bmp", "dib");
        fileBadge("HEIC", 0xFF37474F, "HEIC image", "heic", "heics");
        fileBadge("HEIF", 0xFF546E7A, "HEIF image", "heif", "heifs");
        fileBadge("AVIF", 0xFFAD1457, "AVIF image", "avif");
        fileBadge("ICO", 0xFFBF360C, "Icon", "ico", "cur", "ani");
        fileBadge("ICNS", 0xFF5D4037, "macOS icon", "icns");
        fileBadge("TIFF", 0xFF006064, "TIFF image", "tiff", "tif");
        fileBadge("RAW", 0xFF263238, "Camera RAW",
                "raw", "cr2", "cr3", "nef", "dng", "arw", "orf", "rw2", "pef", "srw");
        fileBadge("PSD", 0xFF01579B, "Photoshop document", "psd", "psb");
        fileBadge("AI", 0xFFBF360C, "Illustrator document", "ai");
        fileBadge("SKCH", 0xFF6D4C41, "Sketch document", "sketch");
        fileBadge("FIG", 0xFF6A1B9A, "Figma design", "fig");
        fileBadge("XD", 0xFF6A1B4D, "Adobe XD design", "xd");
        fileBadge("XCF", 0xFF5D4037, "GIMP image", "xcf");
        fileBadge("KRA", 0xFF7B1FA2, "Krita image", "kra");
        fileBadge("EPS", 0xFF455A64, "EPS graphic", "eps", "cdr", "indd");
        fileBadge("ORA", 0xFF2E7D32, "OpenRaster image",
                "ora", "sai", "clip", "afphoto", "afdesign");

        // Documents and ebooks.
        fileBadge("PDF", 0xFFC62828, "PDF document", "pdf");
        fileBadge("DOC", 0xFF1565C0, "Word document", "doc", "dot", "wpd", "wps");
        fileBadge("DOCX", 0xFF0D47A1, "Word document", "docx", "docm", "dotx");
        fileBadge("XLS", 0xFF2E7D32, "Excel spreadsheet", "xls", "xlt");
        fileBadge("XLSX", 0xFF1B5E20, "Excel spreadsheet", "xlsx", "xlsm", "xlsb");
        fileBadge("PPT", 0xFFBF360C, "PowerPoint presentation", "ppt", "pps", "pot");
        fileBadge("PPTX", 0xFFAD1457, "PowerPoint presentation", "pptx", "pptm", "ppsx");
        fileBadge("ODT", 0xFF0277BD, "OpenDocument text", "odt", "ott");
        fileBadge("ODS", 0xFF00695C, "OpenDocument spreadsheet", "ods", "ots");
        fileBadge("ODP", 0xFF6A1B4D, "OpenDocument presentation", "odp", "otp");
        fileBadge("RTF", 0xFF455A64, "Rich Text document", "rtf");
        fileBadge("EPUB", 0xFF6A1B9A, "EPUB ebook", "epub");
        fileBadge("MOBI", 0xFF5D4037, "Mobipocket ebook", "mobi", "prc");
        fileBadge("AZW", 0xFF37474F, "Kindle ebook", "azw");
        fileBadge("AZW3", 0xFF263238, "Kindle ebook", "azw3", "kfx");
        fileBadge("FB2", 0xFF006064, "FictionBook ebook", "fb2");
        fileBadge("CHM", 0xFF7B1FA2, "Compiled HTML help", "chm");
        fileBadge("DJVU", 0xFF33691E, "DjVu document", "djvu", "djv");
        fileBadge("XPS", 0xFF512DA8, "XPS document", "xps", "oxps");
        fileBadge("CBZ", 0xFFAD1457, "Comic archive", "cbz", "cbr", "cb7", "cbt");
        fileBadge("PAGES", 0xFFBF360C, "Apple Pages document", "pages");
        fileBadge("NUM", 0xFF2E7D32, "Apple Numbers spreadsheet", "numbers");

        // Databases, data and ML models. (.bin stays Linux/native.)
        fileBadge("MDB", 0xFF6A1B4D, "Access database", "mdb");
        fileBadge("ACCDB", 0xFF7B1FA2, "Access database", "accdb", "accde");
        fileBadge("DUCK", 0xFF827717, "DuckDB database", "duckdb", "ddb");
        fileBadge("PARQT", 0xFF00695C, "Parquet data", "parquet", "pq");
        fileBadge("ARROW", 0xFFAD1457, "Arrow data", "arrow", "ipc");
        fileBadge("AVRO", 0xFF1565C0, "Avro data", "avro");
        fileBadge("ORC", 0xFF2E7D32, "ORC data", "orc");
        fileBadge("FEATH", 0xFF6A1B9A, "Feather data", "feather");
        fileBadge("HDF5", 0xFF37474F, "HDF5 data", "hdf5", "h5", "hdf", "he5");
        fileBadge("MAT", 0xFF01579B, "MATLAB data", "mat");
        fileBadge("NPZ", 0xFF0277BD, "NumPy archive", "npz");
        fileBadge("NPY", 0xFF006064, "NumPy array", "npy");
        fileBadge("PKL", 0xFF455A64, "Python pickle",
                "pickle", "pkl", "joblib", "dill");
        fileBadge("ONNX", 0xFF37474F, "ONNX model", "onnx");
        fileBadge("PT", 0xFFBF360C, "PyTorch model", "pt", "pth", "ckpt");
        fileBadge("SAFE", 0xFF6A1B4D, "SafeTensors model", "safetensors");
        fileBadge("GGUF", 0xFF5D4037, "GGUF model", "gguf", "ggml");
        fileBadge("KERAS", 0xFFB71C1C, "Keras model", "keras", "h5model");
        fileBadge("TFLIT", 0xFF00695C, "TensorFlow Lite model", "tflite");
        fileBadge("MLMDL", 0xFF263238, "Core ML model", "mlmodel");
        fileBadge("DBF", 0xFF6D4C41, "dBASE database", "dbf", "gdb", "realm", "lmdb");

        // Binary certificates / keystores (text PEM etc. are CERT/KEY above).
        fileBadge("DER", 0xFF00695C, "DER certificate", "der");
        fileBadge("P12", 0xFF7B1FA2, "PKCS#12 keystore", "p12", "pfx");
        fileBadge("KSTR", 0xFFAD1457, "Java keystore", "keystore", "jks", "bks");
        fileBadge("KDBX", 0xFF2E7D32, "KeePass database", "kdbx");

        // Executables / system binaries not already registered.
        fileBadge("SCR", 0xFF37474F, "Screensaver / executable", "scr", "cpl", "ocx");
        fileBadge("SYS", 0xFF263238, "System driver", "sys", "drv", "vxd");
        fileBadge("EFI", 0xFF455A64, "UEFI executable", "efi");

        // Disk and VM images.
        fileBadge("ISO", 0xFF455A64, "Disk image", "iso");
        fileBadge("IMG", 0xFF546E7A, "Disk image", "img", "ima", "flp", "vfd");
        fileBadge("VMDK", 0xFF1565C0, "VMware disk", "vmdk");
        fileBadge("VDI", 0xFF0277BD, "VirtualBox disk", "vdi", "vbox");
        fileBadge("QCOW2", 0xFFBF360C, "QEMU disk", "qcow2", "qcow");
        // .vhd stays VHDL (existing code mapping); .vhdx is the disk image.
        fileBadge("VHDX", 0xFF00695C, "Virtual hard disk", "vhdx");
        fileBadge("OVA", 0xFF6A1B9A, "Virtual appliance", "ova");
        fileBadge("OVF", 0xFF7B1FA2, "Virtual appliance", "ovf");
        fileBadge("WIM", 0xFF0D47A1, "Windows image", "wim", "esd", "swm");
        fileBadge("HDD", 0xFF37474F, "Virtual disk", "hdd", "sparseimage");

        // 3D / CAD not already registered.
        fileBadge("SKP", 0xFFAD1457, "SketchUp model", "skp");
        fileBadge("RVT", 0xFF1565C0, "Revit model", "rvt", "nwd", "ifc");

        // Subtitles and lyrics.
        fileBadge("SRT", 0xFF00695C, "SubRip subtitles", "srt");
        fileBadge("VTT", 0xFF006064, "WebVTT subtitles", "vtt");
        fileBadge("ASS", 0xFF7B1FA2, "ASS subtitles", "ass", "ssa");
        fileBadge("SUB", 0xFF455A64, "Subtitles", "sub", "sbv", "smi", "ttml", "dfxp");
        fileBadge("LRC", 0xFFAD1457, "Lyrics", "lrc");

        // Torrents, playlists, temporary and partial files.
        fileBadge("TOR", 0xFF2E7D32, "Torrent", "torrent");
        fileBadge("M3U", 0xFF1565C0, "Playlist", "m3u", "m3u8", "pls");
        fileBadge("BAK", 0xFF6D4C41, "Backup file", "bak", "old", "orig", "rej", "blend1");
        fileBadge("TMP", 0xFF546E7A, "Temporary file",
                "tmp", "temp", "cache", "swp", "swo");
        fileBadge("PART", 0xFFBF360C, "Partial download",
                "part", "crdownload", "download", "partial", "opdownload");

        // Games and ROMs. (.cue is a disc cue sheet, not the CUE language;
        // .bin stays Linux/native, .3ds stays 3D Studio.)
        fileBadge("PAK", 0xFF5D4037, "Game archive", "pak", "wad", "big", "vpk");
        fileBadge("ROM", 0xFF6A1B4D, "ROM", "rom");
        fileBadge("NES", 0xFFC62828, "NES ROM", "nes", "fds");
        fileBadge("SMC", 0xFF7B1FA2, "SNES ROM", "smc", "sfc", "swc");
        fileBadge("GB", 0xFF33691E, "Game Boy ROM", "gb", "gbc");
        fileBadge("GBA", 0xFF4527A0, "Game Boy Advance ROM", "gba", "agb");
        fileBadge("NDS", 0xFFAD1457, "Nintendo DS ROM", "nds", "dsi");
        fileBadge("N64", 0xFF37474F, "Nintendo 64 ROM", "n64", "z64", "v64");
        fileBadge("CUE", 0xFF455A64, "Disc cue sheet", "cue");
        fileBadge("SAV", 0xFF00695C, "Save file", "sav", "srm", "state");
        fileBadge("DAT", 0xFF546E7A, "Data file", "dat", "data", "dump");

        // Mail, contacts, calendar, geo, finance, shortcuts.
        fileBadge("ICS", 0xFF1565C0, "Calendar", "ics", "ical", "ifb");
        fileBadge("VCF", 0xFF00695C, "Contact card", "vcf", "vcard");
        fileBadge("EML", 0xFF0277BD, "Email message", "eml", "emlx");
        fileBadge("MSG", 0xFF0D47A1, "Outlook message", "msg");
        fileBadge("OST", 0xFF37474F, "Outlook data", "ost");
        fileBadge("PST", 0xFF263238, "Outlook data", "pst");
        fileBadge("MBOX", 0xFF5D4037, "Mailbox", "mbox");
        fileBadge("GPX", 0xFF2E7D32, "GPS track", "gpx", "fit", "tcx");
        fileBadge("KML", 0xFF33691E, "KML geo data", "kml");
        fileBadge("KMZ", 0xFF1B5E20, "KMZ geo data", "kmz");
        fileBadge("OFX", 0xFF006064, "Finance data", "ofx", "qfx");
        fileBadge("QIF", 0xFF00796B, "Finance data", "qif");
        fileBadge("LNK", 0xFF455A64, "Shortcut", "lnk", "webloc", "alias");

        // Special filenames.
        name(R.drawable.ic_lang_docker, 0xFF2496ED, "Docker",
                "dockerfile", ".dockerignore", "docker-compose.yml",
                "docker-compose.yaml", "compose.yml", "compose.yaml");
        name(R.drawable.ic_lang_git, 0xFFF03C2E, "Git",
                ".gitignore", ".gitattributes", ".gitmodules", ".gitkeep");
        name(R.drawable.ic_lang_npm, 0xFFCB3837, "npm / Node",
                "package.json", "package-lock.json", ".npmrc", "yarn.lock",
                "pnpm-lock.yaml", "bun.lockb", "deno.json", "deno.jsonc");
        name(R.drawable.ic_lang_gradle, 0xFF17809E, "Gradle",
                "build.gradle", "build.gradle.kts", "settings.gradle",
                "settings.gradle.kts", "gradle.properties", "gradlew",
                "gradlew.bat", "libs.versions.toml");
        name(R.drawable.ic_lang_android, 0xFF2EA563, "Android",
                "androidmanifest.xml", "proguard-rules.pro",
                "consumer-rules.pro", "local.properties");
        name(R.drawable.ic_lang_python, 0xFF3776AB, "Python",
                "requirements.txt", "pipfile", "pipfile.lock", "pyproject.toml",
                "setup.py", "setup.cfg", "tox.ini", "pytest.ini", "conftest.py",
                "manage.py", "wsgi.py", "asgi.py");
        name(R.drawable.ic_lang_ruby, 0xFFCC342D, "Ruby",
                "gemfile", "gemfile.lock", "rakefile", "podfile", "vagrantfile",
                "brewfile", "fastfile", "appfile");
        name(R.drawable.ic_lang_rust, 0xFFB87333, "Rust",
                "cargo.toml", "cargo.lock", "rust-toolchain.toml");
        name(R.drawable.ic_lang_go, 0xFF009DC5, "Go",
                "go.mod", "go.sum", "go.work", "go.work.sum");
        name(R.drawable.ic_lang_php, 0xFF777BB4, "PHP",
                "composer.json", "composer.lock", "artisan", ".php-version");
        name(R.drawable.ic_lang_gnubash, 0xFF4CA524, "Shell / Make",
                "makefile", "gnumakefile", "cmakelists.txt", ".bashrc",
                ".zshrc", ".profile", ".bash_profile", "justfile",
                "taskfile.yml", "taskfile.yaml", "procfile", "brewfile.sh");
        name(R.drawable.ic_lang_json, 0xFFE8A33D, "Config",
                "tsconfig.json", "jsconfig.json", ".eslintrc", ".prettierrc",
                ".babelrc", "angular.json", "nx.json", "turbo.json",
                "vercel.json", "firebase.json", ".firebaserc");
        name(R.drawable.ic_lang_markdown, 0xFF4A90D9, "Markdown",
                "readme.md", "license.md", "changelog.md", "contributing.md",
                "code_of_conduct.md", "security.md", "privacy.md");
        name(R.drawable.ic_lang_yaml, 0xFFCB171E, "YAML / CI",
                ".gitlab-ci.yml", ".travis.yml", "azure-pipelines.yml",
                "bitbucket-pipelines.yml", "pubspec.yaml", "pubspec.lock",
                "environment.yml", "mkdocs.yml", "_config.yml");
        name(R.drawable.ic_lang_androidstudio, 0xFF2EA563, "Android Studio",
                ".idea", "workspace.xml", "modules.xml");

        nameBadge("LIC", 0xFF6D4C41, "License",
                "license", "licence", "copying", "license.txt",
                "licence.txt", "copying.txt", "notice", "notice.txt");
        nameBadge("TXT", 0xFF546E7A, "Readme",
                "readme", "readme.txt", "authors", "authors.txt",
                "contributors", "todo");
        nameBadge("LOG", 0xFF455A64, "Changelog",
                "changelog", "changelog.txt", "history", "news");
        nameBadge("INI", 0xFF455A64, "EditorConfig", ".editorconfig");
        nameBadge("ENV", 0xFF827717, "Environment",
                ".env", ".env.example", ".env.sample", ".env.template",
                ".env.local", ".envrc");
        nameBadge("CI", 0xFF37474F, "Jenkins pipeline", "jenkinsfile");
        nameBadge("TASK", 0xFF00695C, "Taskfile",
                "taskfile", "taskfile.dist.yml", "taskfile.dist.yaml");
        nameBadge("EARTH", 0xFF2E7D32, "Earthfile", "earthfile");
        nameBadge("TILT", 0xFFAD1457, "Tiltfile", "tiltfile");
        nameBadge("CADDY", 0xFF006064, "Caddyfile", "caddyfile");
        nameBadge("MESON", 0xFF1565C0, "Meson build", "meson.build");
        nameBadge("NGINX", 0xFF1B5E20, "nginx config", "nginx.conf");
        nameBadge("HTTPD", 0xFFBF360C, "Apache config", "httpd.conf");
        nameBadge("HTA", 0xFF6D4C41, "Apache .htaccess", ".htaccess");
        nameBadge("KEY", 0xFFAD1457, "SSH / password file",
                ".htpasswd", "known_hosts", "authorized_keys",
                "id_rsa", "id_rsa.pub", "id_ed25519", "id_ed25519.pub",
                "id_ecdsa", "id_ecdsa.pub", "id_dsa", "id_dsa.pub");
        nameBadge("YARN", 0xFF1565C0, "Yarn config", ".yarnrc", ".yarnrc.yml");
        nameBadge("NVM", 0xFF2E7D32, "Node version", ".nvmrc", ".node-version");
        nameBadge("PYVER", 0xFF01579B, "Python version", ".python-version");
        nameBadge("ASDF", 0xFF6A1B4D, "Tool versions", ".tool-versions");
        name(R.drawable.ic_lang_yaml, 0xFFCB171E, "Ansible",
                "ansible.yml", "playbook.yml", "site.yml",
                "requirements.yml", "ansible.cfg");
        fileNameBadge("DS", 0xFF546E7A, "macOS metadata", ".ds_store");
        fileNameBadge("DB", 0xFF37474F, "Thumbnail cache", "thumbs.db");
    }

    private LanguageIcons() {
    }

    /** Compound extensions that have their own mapping, longest first. */
    private static final String[] COMPOUND_EXTENSIONS = {
            ".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst", ".tar.lz4",
            ".tar.lzma", ".blade.php", ".gradle.kts", ".component.ts",
            ".module.ts", ".service.ts", ".d.ts", ".min.js", ".min.css",
    };

    /**
     * Lowercase extension without the dot, or "" when there is none.
     * Mapped compound extensions are kept whole ("tar.gz", "d.ts").
     */
    public static String extension(String fileName) {
        if (fileName == null) return "";
        String n = fileName.toLowerCase(Locale.ROOT);
        for (String compound : COMPOUND_EXTENSIONS) {
            if (n.endsWith(compound) && n.length() > compound.length()) {
                return compound.substring(1);
            }
        }
        int dot = n.lastIndexOf('.');
        if (dot <= 0 || dot == n.length() - 1) return "";
        return n.substring(dot + 1);
    }

    private static boolean isEnvFile(String lower) {
        return lower.equals(".env") || lower.equals(".envrc")
                || lower.startsWith(".env.");
    }

    /**
     * Language badge/logo for code, config and text files, or null when
     * the file is not one of those. Use iconForFile() for a file-list
     * icon that must never be blank.
     */
    public static Badge forFile(String fileName) {
        if (fileName == null) return null;
        String lower = fileName.toLowerCase(Locale.ROOT);
        Badge byName = BY_NAME.get(lower);
        if (byName != null) return byName;
        if (isEnvFile(lower)) {
            return new Badge(0, "ENV", 0xFF827717, "Environment");
        }
        String ext = extension(fileName);
        if (ext.isEmpty()) return null;
        return BY_EXT.get(ext);
    }

    public static boolean isCode(String fileName) {
        return forFile(fileName) != null;
    }

    /** Dark badge backgrounds, all readable under white label text. */
    private static final int[] FALLBACK_COLORS = {
            0xFF37474F, 0xFF5D4037, 0xFF6A1B4D, 0xFF4527A0, 0xFF1A237E,
            0xFF0D47A1, 0xFF01579B, 0xFF006064, 0xFF004D40, 0xFF1B5E20,
            0xFF33691E, 0xFF827717, 0xFFBF360C, 0xFFB71C1C, 0xFFAD1457,
            0xFF4A148C,
    };

    private static int fallbackColor(String key) {
        int hash = 0;
        for (int i = 0; i < key.length(); i++) {
            hash = 31 * hash + key.charAt(i);
        }
        return FALLBACK_COLORS[Math.floorMod(hash, FALLBACK_COLORS.length)];
    }

    /** Uppercase alphanumeric badge label, at most 5 characters. */
    private static String badgeLabel(String raw) {
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < raw.length() && out.length() < 5; i++) {
            char c = raw.charAt(i);
            if (Character.isLetterOrDigit(c)) {
                out.append(Character.toUpperCase(c));
            }
        }
        return out.toString();
    }

    /**
     * Icon/badge for any file: never null, never blank. Known code and
     * file formats get their proper logo or badge; unknown extensions
     * get a deterministic colored badge from the extension itself,
     * dotfiles from their name, and extensionless files a FILE badge.
     * APK/AAB/APKS/XAPK are not registered here on purpose: show the
     * real APK icon for those instead of this fallback badge.
     */
    private static final java.util.Map<String, Badge> ICON_CACHE =
            new java.util.concurrent.ConcurrentHashMap<>();

    public static Badge iconForFile(String fileName) {
        if (fileName != null && !fileName.isEmpty()) {
            Badge cached = ICON_CACHE.get(fileName);
            if (cached != null) return cached;
            Badge fresh = iconForFileUncached(fileName);
            if (ICON_CACHE.size() < 4096) ICON_CACHE.put(fileName, fresh);
            return fresh;
        }
        return iconForFileUncached(fileName);
    }

    private static Badge iconForFileUncached(String fileName) {
        if (fileName == null || fileName.isEmpty()) {
            return new Badge(0, "FILE", 0xFF455A64, "File");
        }
        String lower = fileName.toLowerCase(Locale.ROOT);
        Badge byName = BY_NAME.get(lower);
        if (byName != null) return byName;
        Badge fileByName = FILE_NAME.get(lower);
        if (fileByName != null) return fileByName;
        if (isEnvFile(lower)) {
            return new Badge(0, "ENV", 0xFF827717, "Environment");
        }
        String ext = extension(fileName);
        if (!ext.isEmpty()) {
            Badge badge = BY_EXT.get(ext);
            if (badge != null) return badge;
            badge = FILE_EXT.get(ext);
            if (badge != null) return badge;
            String label = badgeLabel(ext);
            if (!label.isEmpty()) {
                return new Badge(0, label, fallbackColor(ext),
                        label + " file");
            }
            return new Badge(0, "FILE", 0xFF455A64, "File");
        }
        if (lower.startsWith(".") && lower.length() > 1) {
            String label = badgeLabel(lower.substring(1));
            if (!label.isEmpty()) {
                return new Badge(0, label, fallbackColor(lower), "Dotfile");
            }
        }
        return new Badge(0, "FILE", 0xFF455A64, "File");
    }
}
