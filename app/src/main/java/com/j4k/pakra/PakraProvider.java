package com.j4k.pakra;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.net.Uri;
import android.os.ParcelFileDescriptor;
import android.provider.OpenableColumns;
import android.webkit.MimeTypeMap;

import java.io.File;
import java.io.FileNotFoundException;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

/**
 * Read-only provider so files opened or installed from Pakra can be
 * handed to other apps as content:// URIs (no file:// exposure).
 * URI form: content://com.j4k.pakra.files/file/<url-encoded path>
 * Exported=false in the manifest with grantUriPermissions=true:
 * only URIs Pakra grants (open-with, share, install, drag-out)
 * are readable by the receiving app.
 */
public class PakraProvider extends ContentProvider {

    private static final Map<String, String> MIME = buildMimeMap();

    private static void put(Map<String, String> m, String ext,
                            String mime) {
        m.put(ext, mime);
    }

    private static Map<String, String> buildMimeMap() {
        Map<String, String> m = new HashMap<>();
        put(m, "3ds", "application/octet-stream"); put(m, "3g2", "video/mp4"); put(m, "3gp", "video/mp4"); put(m, "3gpp", "video/mp4");
        put(m, "7z", "application/x-7z-compressed"); put(m, "a", "application/x-static-library"); put(m, "aab", "application/x-android-bundle"); put(m, "aac", "audio/aac");
        put(m, "aar", "application/zip"); put(m, "ac", "text/plain"); put(m, "ac3", "audio/vnd.dolby.dd-raw"); put(m, "accdb", "application/vnd.ms-access");
        put(m, "adts", "audio/aac"); put(m, "afm", "application/x-font-type1"); put(m, "ai", "application/vnd.adobe.illustrator"); put(m, "aif", "audio/aiff");
        put(m, "aifc", "audio/aiff"); put(m, "aiff", "audio/aiff"); put(m, "am", "text/plain"); put(m, "amr", "audio/amr");
        put(m, "ape", "audio/x-ape"); put(m, "apk", "application/vnd.android.package-archive"); put(m, "apkm", "application/zip"); put(m, "apks", "application/zip");
        put(m, "apng", "image/png"); put(m, "appimage", "application/x-executable"); put(m, "art", "application/x-dex"); put(m, "arw", "image/x-sony-arw");
        put(m, "asc", "application/pgp-keys"); put(m, "asf", "video/x-ms-wmv"); put(m, "asm", "text/x-asm"); put(m, "asp", "text/html");
        put(m, "aspx", "text/html"); put(m, "ass", "text/plain"); put(m, "assetbundle", "application/octet-stream"); put(m, "asx", "video/x-ms-asf");
        put(m, "atom", "application/atom+xml"); put(m, "au", "audio/basic"); put(m, "authors", "text/plain"); put(m, "avci", "image/heif");
        put(m, "avi", "video/x-msvideo"); put(m, "avif", "image/avif"); put(m, "awb", "audio/amr"); put(m, "ax", "application/x-sharedlib");
        put(m, "azw", "application/vnd.amazon.ebook"); put(m, "azw3", "application/vnd.amazon.ebook"); put(m, "azw4", "application/x-mobipocket-ebook"); put(m, "babelrc", "text/plain");
        put(m, "bash", "text/x-shellscript"); put(m, "bat", "text/x-shellscript"); put(m, "bdf", "application/x-font-bdf"); put(m, "bib", "application/x-tex");
        put(m, "bin", "application/octet-stream"); put(m, "blend", "application/x-blender"); put(m, "blend1", "application/x-blender"); put(m, "bmp", "image/bmp");
        put(m, "br", "application/x-brotli"); put(m, "btm", "text/x-shellscript"); put(m, "bwf", "audio/wav"); put(m, "bz", "application/x-bzip");
        put(m, "bz2", "application/x-bzip2"); put(m, "c", "text/x-c"); put(m, "c++", "text/x-c++src"); put(m, "cab", "application/x-msdownload");
        put(m, "cabal", "text/x-haskell"); put(m, "caf", "audio/aiff"); put(m, "cb7", "application/x-mobipocket-ebook"); put(m, "cba", "application/x-mobipocket-ebook");
        put(m, "cbr", "application/vnd.comicbook-rar"); put(m, "cbt", "application/x-mobipocket-ebook"); put(m, "cbz", "application/vnd.comicbook+zip"); put(m, "cc", "text/x-c++src");
        put(m, "cdr", "application/x-iso9660-image"); put(m, "cer", "application/x-x509-ca-cert"); put(m, "cfg", "text/plain"); put(m, "changelog", "text/plain");
        put(m, "chm", "application/vnd.ms-htmlhelp"); put(m, "cia", "application/octet-stream"); put(m, "cjs", "text/javascript"); put(m, "class", "application/java-vm");
        put(m, "clj", "text/x-clojure"); put(m, "cljc", "text/x-clojure"); put(m, "cljs", "text/x-clojure"); put(m, "cls", "application/x-tex");
        put(m, "cmake", "text/plain"); put(m, "cmd", "text/x-shellscript"); put(m, "coffee", "text/javascript"); put(m, "com", "application/x-msdownload");
        put(m, "conf", "text/plain"); put(m, "config", "application/xml"); put(m, "cpl", "application/x-msdownload"); put(m, "cpp", "text/x-c++src");
        put(m, "cr2", "image/x-canon-cr2"); put(m, "cr3", "image/x-canon-cr2"); put(m, "crt", "application/x-x509-ca-cert"); put(m, "crx", "application/zip");
        put(m, "cs", "text/x-csharp"); put(m, "csh", "application/x-csh"); put(m, "csproj", "application/xml"); put(m, "css", "text/css");
        put(m, "csv", "text/csv"); put(m, "csx", "text/x-csharp"); put(m, "cts", "text/javascript"); put(m, "cu", "text/x-c++src");
        put(m, "cue", "application/x-cue"); put(m, "cuh", "text/x-c++src"); put(m, "cur", "image/x-icon"); put(m, "cxx", "text/x-c++src");
        put(m, "dae", "model/vnd.collada+xml"); put(m, "dart", "text/x-dart"); put(m, "dat", "application/octet-stream"); put(m, "db", "application/x-sqlite3");
        put(m, "db3", "application/x-sqlite3"); put(m, "db4", "application/x-sqlite3"); put(m, "dbf", "application/x-shapefile"); put(m, "dcr", "application/x-director");
        put(m, "ddl", "text/x-sql"); put(m, "dds", "image/vnd.microsoft.dds"); put(m, "deb", "application/vnd.debian.binary-package"); put(m, "der", "application/pkix-cert");
        put(m, "dex", "application/x-dex"); put(m, "dib", "image/bmp"); put(m, "diff", "text/x-diff"); put(m, "dir", "application/x-director");
        put(m, "diz", "text/plain"); put(m, "djv", "image/vnd.djvu"); put(m, "djvu", "image/vnd.djvu"); put(m, "dll", "application/x-msdownload");
        put(m, "dmg", "application/x-apple-diskimage"); put(m, "dml", "text/x-sql"); put(m, "dng", "image/x-adobe-dng"); put(m, "doc", "application/msword");
        put(m, "dockerignore", "text/plain"); put(m, "docm", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"); put(m, "docx", "application/zip"); put(m, "dot", "application/msword");
        put(m, "dotm", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"); put(m, "dotx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"); put(m, "drv", "application/x-msdownload"); put(m, "dtd", "application/xml");
        put(m, "dts", "audio/vnd.dolby.dd-raw"); put(m, "dtshd", "audio/vnd.dolby.dd-raw"); put(m, "dtx", "application/x-tex"); put(m, "dump", "application/octet-stream");
        put(m, "dvi", "application/x-dvi"); put(m, "dwg", "application/acad"); put(m, "dwt", "application/acad"); put(m, "dxf", "application/acad");
        put(m, "dxr", "application/x-director"); put(m, "dylib", "application/x-sharedlib"); put(m, "eac3", "audio/vnd.dolby.dd-raw"); put(m, "ear", "application/zip");
        put(m, "editorconfig", "text/plain"); put(m, "edn", "text/x-clojure"); put(m, "egg", "application/zip"); put(m, "ejs", "text/html");
        put(m, "elf", "application/x-executable"); put(m, "eml", "message/rfc822"); put(m, "entitlements", "application/xml"); put(m, "env", "text/plain");
        put(m, "eot", "application/vnd.ms-fontobject"); put(m, "eps", "application/postscript"); put(m, "epub", "application/epub+zip"); put(m, "erb", "text/x-ruby");
        put(m, "erl", "text/x-erlang"); put(m, "eslintrc", "text/plain"); put(m, "ex", "text/x-elixir"); put(m, "exe", "application/x-msdownload");
        put(m, "exr", "image/x-exr"); put(m, "exs", "text/x-elixir"); put(m, "f4v", "video/x-flv"); put(m, "fb2", "application/x-fictionbook+xml");
        put(m, "fb3", "application/x-mobipocket-ebook"); put(m, "fbx", "application/x-3ds"); put(m, "fig", "application/x-figma"); put(m, "filters", "application/xml");
        put(m, "fish", "text/x-shellscript"); put(m, "flac", "application/x-flac"); put(m, "flv", "video/x-flv"); put(m, "fodg", "application/vnd.oasis.opendocument.graphics");
        put(m, "fodp", "application/vnd.oasis.opendocument.presentation"); put(m, "fods", "application/vnd.oasis.opendocument.spreadsheet"); put(m, "fodt", "application/vnd.oasis.opendocument.text"); put(m, "fsproj", "application/xml");
        put(m, "gas", "text/x-asm"); put(m, "gb", "application/octet-stream"); put(m, "gba", "application/octet-stream"); put(m, "gbc", "application/octet-stream");
        put(m, "gemspec", "text/x-ruby"); put(m, "geojson", "application/geo+json"); put(m, "gif", "image/gif"); put(m, "gitattributes", "text/plain");
        put(m, "gitignore", "text/plain"); put(m, "glb", "model/gltf-binary"); put(m, "gltf", "model/gltf+json"); put(m, "go", "text/x-go");
        put(m, "gpg", "application/pgp-keys"); put(m, "gpx", "application/gpx+xml"); put(m, "gradle", "text/plain"); put(m, "gsf", "application/x-font-ghostscript");
        put(m, "gz", "application/gzip"); put(m, "gzip", "application/gzip"); put(m, "h", "text/x-c"); put(m, "haml", "text/html");
        put(m, "handlebars", "text/html"); put(m, "har", "application/zip"); put(m, "hbs", "text/html"); put(m, "hdr", "image/vnd.radiance");
        put(m, "heic", "image/heic"); put(m, "heics", "image/heic"); put(m, "heif", "image/heif"); put(m, "heifs", "image/heif");
        put(m, "hh", "text/x-c++src"); put(m, "hpp", "text/x-c++src"); put(m, "hrl", "text/x-erlang"); put(m, "hs", "text/x-haskell");
        put(m, "htm", "text/html"); put(m, "html", "text/html"); put(m, "hxx", "text/x-c++src"); put(m, "ical", "text/calendar");
        put(m, "icb", "image/x-tga"); put(m, "ico", "image/x-icon"); put(m, "ics", "text/calendar"); put(m, "ifb", "text/calendar");
        put(m, "iges", "model/iges"); put(m, "igs", "model/iges"); put(m, "img", "application/x-iso9660-image"); put(m, "in", "text/plain");
        put(m, "indd", "application/x-indesign"); put(m, "inddt", "application/x-indesign"); put(m, "ini", "text/plain"); put(m, "ins", "application/x-tex");
        put(m, "ipa", "application/zip"); put(m, "ipp", "text/x-c++src"); put(m, "ipynb", "text/x-python"); put(m, "ism", "application/vnd.ms-sstr+xml");
        put(m, "ismc", "application/vnd.ms-sstr+xml"); put(m, "iso", "application/x-iso9660-image"); put(m, "jade", "text/html"); put(m, "jar", "application/java-archive");
        put(m, "java", "text/x-java-source"); put(m, "jfif", "image/jpeg"); put(m, "jinja", "text/html"); put(m, "jinja2", "text/html");
        put(m, "jpe", "image/jpeg"); put(m, "jpeg", "image/jpeg"); put(m, "jpg", "image/jpeg"); put(m, "js", "text/javascript");
        put(m, "json", "application/json"); put(m, "json5", "application/json"); put(m, "jsonc", "application/json"); put(m, "jsp", "text/html");
        put(m, "jspx", "text/x-java-source"); put(m, "jsx", "text/javascript"); put(m, "kar", "audio/midi"); put(m, "key", "application/pgp-keys");
        put(m, "kfx", "application/x-mobipocket-ebook"); put(m, "kml", "application/vnd.google-earth.kml+xml"); put(m, "kmz", "application/vnd.google-earth.kmz"); put(m, "ko", "application/x-sharedlib");
        put(m, "kra", "image/x-krita"); put(m, "ksh", "application/x-ksh"); put(m, "kt", "text/x-kotlin"); put(m, "kts", "text/x-kotlin");
        put(m, "la", "application/x-object"); put(m, "less", "text/css"); put(m, "lhs", "text/x-haskell"); put(m, "lib", "application/x-static-library");
        put(m, "license", "text/plain"); put(m, "list", "text/plain"); put(m, "lit", "application/x-mobipocket-ebook"); put(m, "litcoffee", "text/javascript");
        put(m, "lo", "application/x-object"); put(m, "log", "text/plain"); put(m, "lrc", "text/plain"); put(m, "ltx", "application/x-tex");
        put(m, "lua", "text/x-lua"); put(m, "luau", "text/x-lua"); put(m, "lz", "application/x-lzip"); put(m, "lz4", "application/x-lz4");
        put(m, "lzma", "application/x-lzma"); put(m, "m1v", "video/mpeg"); put(m, "m2ts", "video/mp2t"); put(m, "m2v", "video/mpeg");
        put(m, "m3u", "audio/x-mpegurl"); put(m, "m3u8", "application/vnd.apple.mpegurl"); put(m, "m4", "text/plain"); put(m, "m4a", "audio/mp4");
        put(m, "m4b", "audio/mp4"); put(m, "m4p", "audio/mp4"); put(m, "m4v", "video/mp4"); put(m, "ma", "application/x-3ds");
        put(m, "macho", "application/x-mach-binary"); put(m, "map", "application/json"); put(m, "mar", "application/zip"); put(m, "markdown", "text/markdown");
        put(m, "max", "application/x-3ds"); put(m, "mb", "application/x-3ds"); put(m, "md", "text/markdown"); put(m, "mdb", "application/vnd.ms-access");
        put(m, "mdf", "application/x-iso9660-image"); put(m, "mdx", "text/markdown"); put(m, "mem", "application/octet-stream"); put(m, "mht", "multipart/related");
        put(m, "mhtml", "message/rfc822"); put(m, "mid", "application/x-midi"); put(m, "midi", "application/x-midi"); put(m, "mjs", "text/javascript");
        put(m, "mk", "text/plain"); put(m, "mk3d", "video/x-matroska"); put(m, "mka", "application/x-matroska"); put(m, "mkd", "text/markdown");
        put(m, "mks", "application/x-matroska"); put(m, "mksh", "text/x-shellscript"); put(m, "mkv", "application/x-matroska"); put(m, "mo", "application/x-gettext");
        put(m, "mobi", "application/x-mobipocket"); put(m, "mod", "text/x-go"); put(m, "mov", "video/quicktime"); put(m, "mp+", "audio/x-musepack");
        put(m, "mp2", "audio/mpeg"); put(m, "mp3", "audio/mpeg"); put(m, "mp4", "video/mp4"); put(m, "mpa", "audio/mpeg");
        put(m, "mpc", "audio/x-musepack"); put(m, "mpd", "video/vnd.mpeg.dash.mpd"); put(m, "mpe", "video/mpeg"); put(m, "mpeg", "video/mpeg");
        put(m, "mpg", "video/mpeg"); put(m, "mpg4", "video/mp4"); put(m, "mpga", "audio/mpeg"); put(m, "mpkg", "application/vnd.apple.installer+xml");
        put(m, "mpp", "audio/x-musepack"); put(m, "mpv", "video/mpeg"); put(m, "msg", "application/vnd.ms-outlook"); put(m, "msi", "application/x-executable");
        put(m, "msp", "application/x-msdownload"); put(m, "mts", "video/mp2t"); put(m, "mui", "application/x-msdownload"); put(m, "nasm", "text/x-asm");
        put(m, "nds", "application/octet-stream"); put(m, "nef", "image/x-nikon-nef"); put(m, "nes", "application/octet-stream"); put(m, "nfo", "text/plain");
        put(m, "njk", "text/html"); put(m, "notice", "text/plain"); put(m, "npmrc", "text/plain"); put(m, "nrg", "application/x-iso9660-image");
        put(m, "nrw", "image/x-nikon-nef"); put(m, "nupkg", "application/zip"); put(m, "nuspec", "application/xml"); put(m, "o", "application/x-object");
        put(m, "oat", "application/x-dex"); put(m, "obj", "application/x-object"); put(m, "ocx", "application/x-msdownload"); put(m, "odex", "application/x-dex");
        put(m, "odg", "application/vnd.oasis.opendocument.graphics"); put(m, "odp", "application/zip"); put(m, "ods", "application/zip"); put(m, "odt", "application/zip");
        put(m, "oga", "audio/ogg"); put(m, "ogg", "application/x-ogg"); put(m, "ogv", "video/ogg"); put(m, "ogx", "application/ogg");
        put(m, "opus", "audio/opus"); put(m, "orf", "image/x-olympus-orf"); put(m, "osdx", "application/opensearchdescription+xml"); put(m, "osm", "application/vnd.openstreetmap.data+xml");
        put(m, "ost", "application/vnd.ms-outlook"); put(m, "otc", "font/collection"); put(m, "otf", "font/otf"); put(m, "otg", "application/vnd.oasis.opendocument.graphics");
        put(m, "otp", "application/vnd.oasis.opendocument.presentation"); put(m, "ots", "application/vnd.oasis.opendocument.spreadsheet"); put(m, "ott", "application/vnd.oasis.opendocument.text"); put(m, "out", "application/x-executable");
        put(m, "ova", "application/x-iso9660-image"); put(m, "ovf", "application/x-iso9660-image"); put(m, "oxps", "application/x-mobipocket-ebook"); put(m, "p12", "application/x-pkcs12");
        put(m, "p7b", "application/x-pkcs7-certificates"); put(m, "p7c", "application/pkix-cert"); put(m, "p7r", "application/pkix-cert"); put(m, "pak", "application/octet-stream");
        put(m, "pam", "image/x-portable-pixmap"); put(m, "patch", "text/x-diff"); put(m, "pbm", "image/x-portable-pixmap"); put(m, "pcf", "application/x-font-bdf");
        put(m, "pdb", "application/x-mobipocket-ebook"); put(m, "pdf", "application/pdf"); put(m, "pem", "application/x-x509-ca-cert"); put(m, "pfa", "application/x-font-type1");
        put(m, "pfb", "application/x-font-type1"); put(m, "pfx", "application/x-pkcs12"); put(m, "pgm", "image/x-portable-pixmap"); put(m, "pgp", "application/pgp-keys");
        put(m, "php", "text/html"); put(m, "php3", "text/x-php"); put(m, "php4", "text/x-php"); put(m, "php5", "text/x-php");
        put(m, "phps", "text/x-php"); put(m, "phtml", "text/x-php"); put(m, "pjp", "image/jpeg"); put(m, "pjpeg", "image/jpeg");
        put(m, "pkg", "application/vnd.apple.installer+xml"); put(m, "pl", "text/x-perl"); put(m, "plist", "application/xml"); put(m, "pls", "audio/x-mpegurl");
        put(m, "ply", "application/x-3ds"); put(m, "pm", "text/x-perl"); put(m, "png", "image/png"); put(m, "pnm", "image/x-portable-pixmap");
        put(m, "po", "text/x-po"); put(m, "pod", "text/x-perl"); put(m, "pot", "text/x-po"); put(m, "potm", "application/vnd.openxmlformats-officedocument.presentationml.presentation");
        put(m, "potx", "application/vnd.openxmlformats-officedocument.presentationml.presentation"); put(m, "ppa", "application/vnd.ms-powerpoint"); put(m, "ppm", "image/x-portable-pixmap"); put(m, "pps", "application/vnd.ms-powerpoint");
        put(m, "ppsm", "application/vnd.openxmlformats-officedocument.presentationml.presentation"); put(m, "ppsx", "application/vnd.openxmlformats-officedocument.presentationml.presentation"); put(m, "ppt", "application/vnd.ms-powerpoint"); put(m, "pptm", "application/vnd.openxmlformats-officedocument.presentationml.presentation");
        put(m, "pptx", "application/zip"); put(m, "prc", "application/x-mobipocket-ebook"); put(m, "prettierrc", "text/plain"); put(m, "prj", "application/x-shapefile");
        put(m, "proguard", "text/plain"); put(m, "properties", "text/plain"); put(m, "props", "application/xml"); put(m, "ps", "application/postscript");
        put(m, "ps1", "text/x-shellscript"); put(m, "psb", "image/vnd.adobe.photoshop"); put(m, "psd", "image/vnd.adobe.photoshop"); put(m, "psd1", "text/x-shellscript");
        put(m, "psm1", "text/x-shellscript"); put(m, "pst", "application/vnd.ms-outlook"); put(m, "psv", "text/csv"); put(m, "pub", "application/pgp-keys");
        put(m, "pug", "text/html"); put(m, "py", "text/x-python"); put(m, "pyi", "text/x-python"); put(m, "pyw", "text/x-python");
        put(m, "qcow", "application/x-iso9660-image"); put(m, "qcow2", "application/x-iso9660-image"); put(m, "qt", "video/quicktime"); put(m, "r", "text/x-r");
        put(m, "r00", "application/x-rar-compressed"); put(m, "ra", "audio/x-realaudio"); put(m, "raf", "image/x-fuji-raf"); put(m, "rake", "text/x-ruby");
        put(m, "ram", "audio/x-realaudio"); put(m, "rar", "application/x-rar-compressed"); put(m, "rb", "text/x-ruby"); put(m, "rdf", "application/rss+xml");
        put(m, "readme", "text/plain"); put(m, "rej", "text/x-diff"); put(m, "resS", "application/octet-stream"); put(m, "resx", "application/xml");
        put(m, "rev", "application/x-rar-compressed"); put(m, "rgbe", "image/vnd.radiance"); put(m, "rm", "video/vnd.rn-realvideo"); put(m, "rmd", "text/x-r");
        put(m, "rmi", "audio/midi"); put(m, "rmvb", "video/vnd.rn-realvideo"); put(m, "rng", "application/xml"); put(m, "rom", "application/octet-stream");
        put(m, "rpm", "application/x-rpm"); put(m, "rs", "text/rust"); put(m, "rss", "application/rss+xml"); put(m, "rtf", "application/rtf");
        put(m, "ru", "text/x-ruby"); put(m, "rules", "text/plain"); put(m, "run", "application/x-executable"); put(m, "rw2", "image/x-panasonic-rw2");
        put(m, "s", "text/x-asm"); put(m, "s3db", "application/x-sqlite3"); put(m, "sar", "application/zip"); put(m, "sass", "text/css");
        put(m, "sav", "application/octet-stream"); put(m, "sbt", "text/x-scala"); put(m, "sbv", "text/plain"); put(m, "sc", "text/x-scala");
        put(m, "scala", "text/x-scala"); put(m, "scr", "application/x-msdownload"); put(m, "scss", "text/css"); put(m, "sh", "application/x-sh");
        put(m, "shp", "application/x-shapefile"); put(m, "shtml", "text/html"); put(m, "shx", "application/x-shapefile"); put(m, "sig", "application/pgp-keys");
        put(m, "sketch", "application/vnd.sketch"); put(m, "sl3", "application/x-sqlite3"); put(m, "slim", "text/html"); put(m, "smali", "text/plain");
        put(m, "smi", "application/smil+xml"); put(m, "smil", "application/smil+xml"); put(m, "snd", "audio/basic"); put(m, "snf", "application/x-font-bdf");
        put(m, "snupkg", "application/zip"); put(m, "so", "application/x-sharedlib"); put(m, "spc", "application/pkix-cert"); put(m, "spx", "audio/ogg");
        put(m, "sql", "text/x-sql"); put(m, "sqlite", "application/x-sqlite3"); put(m, "sqlite3", "application/x-sqlite3"); put(m, "sr2", "image/x-sony-arw");
        put(m, "srf", "image/x-sony-arw"); put(m, "srt", "application/x-subrip"); put(m, "ssa", "text/plain"); put(m, "state", "application/octet-stream");
        put(m, "step", "model/step"); put(m, "stl", "model/stl"); put(m, "storyboard", "application/xml"); put(m, "stp", "model/step");
        put(m, "sty", "application/x-tex"); put(m, "styl", "text/css"); put(m, "sub", "text/plain"); put(m, "sum", "text/x-go");
        put(m, "svg", "image/svg+xml"); put(m, "svgz", "image/svg+xml"); put(m, "swf", "application/x-shockwave-flash"); put(m, "swift", "text/x-swift");
        put(m, "sys", "application/x-msdownload"); put(m, "sz", "application/x-snappy-framed"); put(m, "t", "text/x-perl"); put(m, "tar", "application/x-tar");
        put(m, "tar.bz2", "application/x-tar"); put(m, "tar.gz", "application/x-tar"); put(m, "tar.lz4", "application/x-tar"); put(m, "tar.lzma", "application/x-tar");
        put(m, "tar.xz", "application/x-tar"); put(m, "tar.zst", "application/x-tar"); put(m, "targets", "application/xml"); put(m, "taz", "application/x-tar");
        put(m, "tbz2", "application/x-bzip2"); put(m, "tcsh", "application/x-csh"); put(m, "tex", "application/x-tex"); put(m, "texi", "application/x-texinfo");
        put(m, "texinfo", "application/x-texinfo"); put(m, "text", "text/plain"); put(m, "tga", "image/x-tga"); put(m, "tgz", "application/gzip");
        put(m, "tif", "image/tiff"); put(m, "tiff", "image/tiff"); put(m, "toast", "application/x-iso9660-image"); put(m, "todo", "text/plain");
        put(m, "toml", "application/toml"); put(m, "topojson", "application/json"); put(m, "torrent", "application/x-bittorrent"); put(m, "tpp", "text/x-c++src");
        put(m, "ts", "video/mp2t"); put(m, "tsv", "text/csv"); put(m, "tsx", "text/javascript"); put(m, "ttc", "font/collection");
        put(m, "ttf", "font/ttf"); put(m, "twig", "text/html"); put(m, "txt", "text/plain"); put(m, "txz", "application/x-xz");
        put(m, "uasset", "application/octet-stream"); put(m, "umap", "application/octet-stream"); put(m, "unity3d", "application/octet-stream"); put(m, "usd", "application/x-3ds");
        put(m, "usda", "application/x-3ds"); put(m, "usdc", "application/x-3ds"); put(m, "usdz", "application/x-3ds"); put(m, "uu", "text/x-uuencode");
        put(m, "uue", "text/x-uuencode"); put(m, "vbproj", "application/xml"); put(m, "vcard", "text/vcard"); put(m, "vcf", "text/vcard");
        put(m, "vcproj", "application/xml"); put(m, "vda", "image/x-tga"); put(m, "vdex", "application/x-dex"); put(m, "vdi", "application/x-iso9660-image");
        put(m, "vhd", "application/x-iso9660-image"); put(m, "vhdx", "application/x-iso9660-image"); put(m, "vmdk", "application/x-iso9660-image"); put(m, "vob", "video/mpeg");
        put(m, "vrml", "application/x-3ds"); put(m, "vsdx", "application/zip"); put(m, "vsix", "application/zip"); put(m, "vst", "image/x-tga");
        put(m, "vtt", "text/vtt"); put(m, "vxd", "application/x-msdownload"); put(m, "wad", "application/octet-stream"); put(m, "wad2", "application/octet-stream");
        put(m, "war", "application/zip"); put(m, "wasm", "application/wasm"); put(m, "wat", "application/wasm"); put(m, "wav", "audio/wav");
        put(m, "wave", "audio/wav"); put(m, "wax", "video/x-ms-asf"); put(m, "wbfs", "application/octet-stream"); put(m, "weba", "audio/webm");
        put(m, "webm", "video/webm"); put(m, "webmanifest", "application/json"); put(m, "webp", "image/webp"); put(m, "whl", "application/zip");
        put(m, "wma", "audio/x-ms-wma"); put(m, "wmv", "video/x-ms-wmv"); put(m, "wmx", "video/x-ms-asf"); put(m, "woff", "application/font-woff");
        put(m, "woff2", "font/woff2"); put(m, "work", "text/x-go"); put(m, "wrl", "application/x-3ds"); put(m, "wv", "audio/x-wavpack");
        put(m, "wvx", "video/x-ms-asf"); put(m, "x3d", "application/x-3ds"); put(m, "xapk", "application/zip"); put(m, "xcf", "image/x-xcf");
        put(m, "xhtml", "text/html"); put(m, "xib", "application/xml"); put(m, "xla", "application/vnd.ms-excel"); put(m, "xlc", "application/vnd.ms-excel");
        put(m, "xlm", "application/vnd.ms-excel"); put(m, "xls", "application/vnd.ms-excel"); put(m, "xlsb", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"); put(m, "xlsm", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet");
        put(m, "xlsx", "application/zip"); put(m, "xlt", "application/vnd.ms-excel"); put(m, "xltm", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"); put(m, "xltx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet");
        put(m, "xml", "application/xml"); put(m, "xpi", "application/zip"); put(m, "xps", "application/x-mobipocket-ebook"); put(m, "xsd", "application/xml");
        put(m, "xsl", "application/xml"); put(m, "xslt", "application/xml"); put(m, "xspf", "application/xspf+xml"); put(m, "xul", "application/vnd.mozilla.xul+xml");
        put(m, "xz", "application/x-xz"); put(m, "yaml", "application/yaml"); put(m, "yarnrc", "text/plain"); put(m, "yml", "application/yaml");
        put(m, "z", "application/x-compress"); put(m, "zip", "application/zip"); put(m, "zipx", "application/zip"); put(m, "zsh", "text/x-shellscript");
        put(m, "zst", "application/zstd"); put(m, "zstd", "application/zstd");
        return m;
    }

    public static Uri uriFor(File file) {
        return new Uri.Builder()
                .scheme("content")
                .authority("com.j4k.pakra.files")
                .appendPath("file")
                .appendPath(file.getAbsolutePath())
                .build();
    }

    private File fileFor(Uri uri) {
        String path = uri.getLastPathSegment();
        if (path == null) return null;
        return new File(path);
    }

    @Override
    public boolean onCreate() {
        return true;
    }

    @Override
    public ParcelFileDescriptor openFile(Uri uri, String mode)
            throws FileNotFoundException {
        File file = fileFor(uri);
        if (file == null || !file.isFile()) {
            throw new FileNotFoundException(String.valueOf(uri));
        }
        int m = ParcelFileDescriptor.MODE_READ_ONLY;
        if (mode != null && mode.contains("w")) {
            m = ParcelFileDescriptor.MODE_READ_WRITE;
        }
        return ParcelFileDescriptor.open(file, m);
    }

    @Override
    public String getType(Uri uri) {
        File file = fileFor(uri);
        if (file == null) return "application/octet-stream";
        return mimeFor(file.getName());
    }

    @Override
    public Cursor query(Uri uri, String[] projection, String selection,
                        String[] selectionArgs, String sortOrder) {
        File file = fileFor(uri);
        MatrixCursor cursor = new MatrixCursor(
                new String[]{OpenableColumns.DISPLAY_NAME,
                        OpenableColumns.SIZE});
        if (file != null) {
            cursor.addRow(new Object[]{file.getName(), file.length()});
        }
        return cursor;
    }

    @Override
    public Uri insert(Uri uri, ContentValues values) {
        return null;
    }

    @Override
    public int delete(Uri uri, String selection, String[] selectionArgs) {
        return 0;
    }

    @Override
    public int update(Uri uri, ContentValues values, String selection,
                      String[] selectionArgs) {
        return 0;
    }

    /**
     * Comprehensive MIME lookup. Known extensions never return the
     * wildcard; unknown files return application/octet-stream so
     * receivers still get a concrete type.
     */
    static String mimeFor(String fileName) {
        if (fileName == null) return "application/octet-stream";
        String lower = fileName.toLowerCase(Locale.ROOT);
        String base = lower;
        int slash = base.lastIndexOf('/');
        if (slash >= 0) base = base.substring(slash + 1);
        switch (base) {
            case "makefile": case "dockerfile": case "cmakelists.txt":
            case "license": case "licence": case "notice":
            case "authors": case "changelog": case "readme":
            case "todo": case ".env": case ".gitignore":
            case ".gitattributes": case ".editorconfig":
            case "gemfile": case "rakefile": case "podfile":
            case "brewfile": case "vagrantfile": case "jenkinsfile":
            case "procfile": case "justfile": case "taskfile":
                return "text/plain";
            default:
                break;
        }
        String ext = LanguageIcons.extension(lower);
        String type = MIME.get(ext);
        if (type != null) return type;
        type = MimeTypeMap.getSingleton()
                .getMimeTypeFromExtension(ext);
        if (type != null) return type;
        if (LanguageIcons.isCode(fileName)) return "text/plain";
        return "application/octet-stream";
    }
}
