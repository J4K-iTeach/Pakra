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

    static {
        // Fetched real logos (Simple Icons).
        ext(R.drawable.ic_lang_python, 0xFF3776AB, "Python", "py", "pyw", "pyi", "pyx", "rpy", "gyp", "gypi", "snakefile", "wsgi");
        ext(R.drawable.ic_lang_javascript, 0xFFF7DF1E, "JavaScript", "js", "mjs", "cjs", "es6", "pac");
        ext(R.drawable.ic_lang_typescript, 0xFF3178C6, "TypeScript", "ts", "mts", "cts");
        ext(R.drawable.ic_lang_react, 0xFF61DAFB, "React", "jsx", "tsx");
        ext(R.drawable.ic_lang_openjdk, 0xFFED8B00, "Java", "java", "jsp", "jsh");
        ext(R.drawable.ic_lang_kotlin, 0xFF7F52FF, "Kotlin", "kt", "kts", "ktm");
        ext(R.drawable.ic_lang_c, 0xFFA8B9CC, "C", "c", "h", "cats", "idc");
        ext(R.drawable.ic_lang_cplusplus, 0xFF00599C, "C++", "cpp", "cxx", "cc", "c++", "hpp", "hh", "hxx", "h++", "tpp", "inl", "cu", "cuh");
        ext(R.drawable.ic_lang_dotnet, 0xFF512BD4, "C# / .NET", "cs", "csx", "fs", "fsx", "vb", "vbs", "xaml", "csproj", "fsproj", "sln", "razor", "cshtml");
        ext(R.drawable.ic_lang_go, 0xFF00ADD8, "Go", "go", "mod", "sum", "work");
        ext(R.drawable.ic_lang_rust, 0xFFDEA584, "Rust", "rs", "rlib");
        ext(R.drawable.ic_lang_php, 0xFF777BB4, "PHP", "php", "php3", "php4", "php5", "phps", "phtml", "blade.php");
        ext(R.drawable.ic_lang_ruby, 0xFFCC342D, "Ruby", "rb", "ru", "rake", "gemspec", "erb", "rhtml", "jbuilder");
        ext(R.drawable.ic_lang_swift, 0xFFF05138, "Swift", "swift");
        ext(R.drawable.ic_lang_dart, 0xFF0175C2, "Dart", "dart");
        ext(R.drawable.ic_lang_html5, 0xFFE34F26, "HTML", "html", "htm", "xhtml", "shtml", "hta", "ejs", "hbs", "handlebars", "mustache", "twig", "jinja", "jinja2", "j2");
        ext(R.drawable.ic_lang_css, 0xFF663399, "CSS", "css");
        ext(R.drawable.ic_lang_sass, 0xFFCC6699, "Sass / SCSS", "scss", "sass", "less", "styl", "stylus");
        ext(R.drawable.ic_lang_json, 0xFF8A8A8A, "JSON", "json", "jsonc", "json5", "geojson", "webmanifest", "ipynb", "har");
        ext(R.drawable.ic_lang_xml, 0xFF005FAD, "XML", "xml", "xsd", "xsl", "xslt", "svg", "plist", "storyboard", "xib", "axml", "resx", "wsdl", "rss", "atom", "opml");
        ext(R.drawable.ic_lang_yaml, 0xFFCB171E, "YAML", "yaml", "yml");
        ext(R.drawable.ic_lang_toml, 0xFF9C4121, "TOML", "toml");
        ext(R.drawable.ic_lang_mysql, 0xFF4479A1, "SQL", "sql", "ddl", "dml", "pgsql", "mysql");
        ext(R.drawable.ic_lang_sqlite, 0xFF0F80CC, "SQLite", "db", "sqlite", "sqlite3", "db3");
        ext(R.drawable.ic_lang_postgresql, 0xFF4169E1, "PostgreSQL", "psql", "pg");
        ext(R.drawable.ic_lang_mongodb, 0xFF47A248, "MongoDB", "bson", "mongo");
        ext(R.drawable.ic_lang_gnubash, 0xFF4EAA25, "Shell", "sh", "bash", "zsh", "ksh", "fish", "command", "tool");
        ext(R.drawable.ic_lang_lua, 0xFF2C2D72, "Lua", "lua", "luau");
        ext(R.drawable.ic_lang_perl, 0xFF0073A1, "Perl", "pl", "pm", "perl", "pod", "t");
        ext(R.drawable.ic_lang_r, 0xFF276DC3, "R", "r", "rdata", "rds", "rda", "rmd", "qmd");
        ext(R.drawable.ic_lang_scala, 0xFFDC322F, "Scala", "scala", "sc", "sbt");
        ext(R.drawable.ic_lang_haskell, 0xFF5D4F85, "Haskell", "hs", "lhs", "hsc", "cabal");
        ext(R.drawable.ic_lang_elixir, 0xFF8847B9, "Elixir", "ex", "exs", "eex", "heex", "leex");
        ext(R.drawable.ic_lang_erlang, 0xFFA90533, "Erlang", "erl", "hrl", "escript");
        ext(R.drawable.ic_lang_clojure, 0xFF5881D8, "Clojure", "clj", "cljs", "cljc", "edn");
        ext(R.drawable.ic_lang_apachegroovy, 0xFF4298B8, "Groovy", "groovy", "gvy", "gy", "gsh", "gradle");
        ext(R.drawable.ic_lang_gradle, 0xFF23A9C7, "Gradle", "gradle.kts");
        ext(R.drawable.ic_lang_markdown, 0xFF8A8A8A, "Markdown", "md", "markdown", "mdown", "mkd", "mdx", "rst", "adoc", "asciidoc", "org", "tex", "latex", "bib");
        ext(R.drawable.ic_lang_vuedotjs, 0xFF4FC08D, "Vue", "vue");
        ext(R.drawable.ic_lang_svelte, 0xFFFF3E00, "Svelte", "svelte");
        ext(R.drawable.ic_lang_android, 0xFF3DDC84, "Android / Smali / DEX", "smali", "dex", "odex", "oat", "vdex", "art", "arsc");
        ext(R.drawable.ic_lang_docker, 0xFF2496ED, "Docker", "dockerfile", "dockerignore");
        ext(R.drawable.ic_lang_git, 0xFFF03C2E, "Git", "gitignore", "gitattributes", "gitmodules", "patch", "diff");
        ext(R.drawable.ic_lang_npm, 0xFFCB3837, "npm", "npmrc", "npmignore");
        ext(R.drawable.ic_lang_deno, 0xFF8A8A8A, "Deno", "deno");
        ext(R.drawable.ic_lang_bun, 0xFFFBF0DF, "Bun", "bun");
        ext(R.drawable.ic_lang_flutter, 0xFF02569B, "Flutter", "flutter");
        ext(R.drawable.ic_lang_angular, 0xFFDD0031, "Angular", "component.ts", "module.ts", "service.ts");
        ext(R.drawable.ic_lang_laravel, 0xFFFF2D20, "Laravel", "laravel");
        ext(R.drawable.ic_lang_django, 0xFF44B78B, "Django", "django");
        ext(R.drawable.ic_lang_spring, 0xFF6DB33F, "Spring", "spring");
        ext(R.drawable.ic_lang_unity, 0xFF8A8A8A, "Unity", "unity", "prefab", "asset", "meta");
        ext(R.drawable.ic_lang_godotengine, 0xFF478CBF, "Godot", "gd", "tscn", "tres", "godot");
        ext(R.drawable.ic_lang_linux, 0xFFFCC624, "Linux / native", "so", "ko", "elf", "bin", "run", "appimage", "deb", "rpm");
        ext(R.drawable.ic_lang_apple, 0xFF8A8A8A, "Apple", "m", "mm", "dylib", "ipa", "app", "xcconfig", "entitlements");
        ext(R.drawable.ic_lang_androidstudio, 0xFF3DDC84, "Android Studio", "iml", "ipr", "iws");

        // Badge fallback languages (correct name + brand-ish color).
        badge("PS", 0xFF5391FE, "PowerShell", "ps1", "psm1", "psd1", "bat", "cmd", "btm");
        badge("ASM", 0xFF6E4C13, "Assembly", "asm", "s", "nasm", "gas", "masm");
        badge("JL", 0xFF9558B2, "Julia", "jl");
        badge("NIM", 0xFFFFE953, "Nim", "nim", "nims", "nimble");
        badge("ZIG", 0xFFF7A41D, "Zig", "zig", "zon");
        badge("V", 0xFF5D87BF, "V", "v", "vsh");
        badge("D", 0xFFB03931, "D", "d", "di");
        badge("OC", 0xFFEE6A1A, "OCaml", "ml", "mli", "mly", "mll");
        badge("FS#", 0xFF378BBA, "F#", "fsharp");
        badge("SOL", 0xFF363636, "Solidity", "sol");
        badge("MOVE", 0xFF8A8A8A, "Move", "move");
        badge("CRY", 0xFF000000, "Crystal", "cr", "ecr");
        badge("FOR", 0xFF734F96, "Fortran", "f", "for", "f90", "f95", "f03", "f08");
        badge("COB", 0xFF005CA5, "COBOL", "cob", "cbl", "cpy");
        badge("PAS", 0xFFB0CE4E, "Pascal", "pas", "pp", "inc", "dpr", "dfm");
        badge("ADA", 0xFF02F88C, "Ada", "adb", "ads", "ada");
        badge("LISP", 0xFF3FB68B, "Lisp", "lisp", "lsp", "cl", "el", "scm", "rkt", "ss");
        badge("PRO", 0xFF74283C, "Prolog", "prolog", "pro", "P");
        badge("VHDL", 0xFFADB2CB, "VHDL / Verilog", "vhd", "vhdl", "sv", "svh", "vlog");
        badge("MAT", 0xFF0076CB, "MATLAB / Octave", "matlab", "fig", "mex");
        badge("SAS", 0xFF0766D1, "SAS / Stata", "sas", "do", "ado");
        badge("AWK", 0xFF4EAA25, "AWK / sed", "awk", "sed");
        badge("TCL", 0xFF8A8A8A, "Tcl", "tcl", "tk", "wish");
        badge("INI", 0xFF8A8A8A, "Config", "ini", "cfg", "conf", "config", "env", "properties", "props", "editorconfig", "reg", "inf", "url", "desktop", "service", "timer", "socket", "mount", "automount", "path", "slice", "scope", "nss");
        badge("TXT", 0xFF8A8A8A, "Text", "txt", "text", "log", "license", "notice", "authors", "changelog", "readme", "todo", "nfo", "diz", "asc", "key", "pem", "crt", "cer", "pub", "sig", "gpg", "pgp");
        badge("CSV", 0xFF217346, "CSV / TSV", "csv", "tsv", "psv", "ssv");
        badge("GLSL", 0xFF5586A4, "Shader", "glsl", "vert", "frag", "geom", "tesc", "tese", "comp", "hlsl", "cg", "shader", "wgsl", "metal");
        badge("PROTO", 0xFF8A8A8A, "Protocol Buffers", "proto", "thrift", "graphql", "gql", "prisma", "avsc", "capnp");
        badge("REGEX", 0xFF8A8A8A, "Regex / grammar", "regex", "g4", "pegjs", "yacc", "lex", "l", "y");
        badge("ASM", 0xFF6E4C13, "Bytecode", "class", "jar", "war", "ear", "wasm", "wat", "pyc", "pyo", "beam", "ez", "luac", "o", "obj", "a", "lib", "dll", "exe", "com", "msi", "dmg", "pkg");
        badge("FONT", 0xFF8A8A8A, "Font", "ttf", "otf", "woff", "woff2", "eot", "fon");
        badge("3D", 0xFF8A8A8A, "3D model", "obj", "stl", "fbx", "gltf", "glb", "blend", "max", "ma", "mb", "3ds", "dae", "ply", "usdz", "step", "stp", "iges", "igs", "dwg", "dxf");

        // Special filenames.
        name(R.drawable.ic_lang_docker, 0xFF2496ED, "Docker",
                "dockerfile", ".dockerignore", "docker-compose.yml",
                "docker-compose.yaml", "compose.yml", "compose.yaml");
        name(R.drawable.ic_lang_git, 0xFFF03C2E, "Git",
                ".gitignore", ".gitattributes", ".gitmodules", ".gitkeep");
        name(R.drawable.ic_lang_npm, 0xFFCB3837, "npm / Node",
                "package.json", "package-lock.json", ".npmrc", "yarn.lock",
                "pnpm-lock.yaml", "bun.lockb", "deno.json", "deno.jsonc");
        name(R.drawable.ic_lang_gradle, 0xFF23A9C7, "Gradle",
                "build.gradle", "build.gradle.kts", "settings.gradle",
                "settings.gradle.kts", "gradle.properties", "gradlew",
                "gradlew.bat", "libs.versions.toml");
        name(R.drawable.ic_lang_android, 0xFF3DDC84, "Android",
                "androidmanifest.xml", "proguard-rules.pro",
                "consumer-rules.pro", "local.properties");
        name(R.drawable.ic_lang_python, 0xFF3776AB, "Python",
                "requirements.txt", "pipfile", "pipfile.lock", "pyproject.toml",
                "setup.py", "setup.cfg", "tox.ini", "pytest.ini", "conftest.py",
                "manage.py", "wsgi.py", "asgi.py");
        name(R.drawable.ic_lang_ruby, 0xFFCC342D, "Ruby",
                "gemfile", "gemfile.lock", "rakefile", "podfile", "vagrantfile",
                "brewfile", "fastfile", "appfile");
        name(R.drawable.ic_lang_rust, 0xFFDEA584, "Rust",
                "cargo.toml", "cargo.lock", "rust-toolchain.toml");
        name(R.drawable.ic_lang_go, 0xFF00ADD8, "Go",
                "go.mod", "go.sum", "go.work", "go.work.sum");
        name(R.drawable.ic_lang_php, 0xFF777BB4, "PHP",
                "composer.json", "composer.lock", "artisan", ".php-version");
        name(R.drawable.ic_lang_gnubash, 0xFF4EAA25, "Shell / Make",
                "makefile", "gnumakefile", "cmakelists.txt", ".bashrc",
                ".zshrc", ".profile", ".bash_profile", "justfile",
                "taskfile.yml", "taskfile.yaml", "procfile", "brewfile.sh");
        name(R.drawable.ic_lang_json, 0xFF8A8A8A, "Config",
                "tsconfig.json", "jsconfig.json", ".eslintrc", ".prettierrc",
                ".babelrc", "angular.json", "nx.json", "turbo.json",
                "vercel.json", "firebase.json", ".firebaserc");
        name(R.drawable.ic_lang_markdown, 0xFF8A8A8A, "Markdown",
                "readme.md", "license.md", "changelog.md", "contributing.md",
                "code_of_conduct.md", "security.md", "privacy.md");
        name(R.drawable.ic_lang_yaml, 0xFFCB171E, "YAML / CI",
                ".gitlab-ci.yml", ".travis.yml", "azure-pipelines.yml",
                "bitbucket-pipelines.yml", "pubspec.yaml", "pubspec.lock",
                "environment.yml", "mkdocs.yml", "_config.yml");
        name(R.drawable.ic_lang_androidstudio, 0xFF3DDC84, "Android Studio",
                ".idea", "workspace.xml", "modules.xml");
    }

    private LanguageIcons() {
    }

    public static String extension(String fileName) {
        String n = fileName.toLowerCase(Locale.ROOT);
        int dot = n.lastIndexOf('.');
        if (dot <= 0 || dot == n.length() - 1) return "";
        // Keep compound extensions that have their own mapping.
        if (n.endsWith(".blade.php")) return "blade.php";
        if (n.endsWith(".gradle.kts")) return "gradle.kts";
        if (n.endsWith(".component.ts")) return "component.ts";
        if (n.endsWith(".module.ts")) return "module.ts";
        if (n.endsWith(".service.ts")) return "service.ts";
        return n.substring(dot + 1);
    }

    /** Returns a language badge/logo, or null when not a code/config file. */
    public static Badge forFile(String fileName) {
        String lower = fileName.toLowerCase(Locale.ROOT);
        Badge byName = BY_NAME.get(lower);
        if (byName != null) return byName;
        if (lower.startsWith(".env")) {
            return new Badge(0, "ENV", 0xFFECD53F, "Environment");
        }
        String ext = extension(fileName);
        if (ext.isEmpty()) return null;
        return BY_EXT.get(ext);
    }

    public static boolean isCode(String fileName) {
        return forFile(fileName) != null;
    }
}
