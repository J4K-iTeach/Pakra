#!/usr/bin/env python3
"""Fetch real language logos for Pakra file icons.

Source: Simple Icons, https://simpleicons.org (CC0 1.0),
fetched from https://cdn.simpleicons.org/{slug} and stored as Android
vector drawables in app/src/main/res/drawable/ic_lang_<slug>.xml.
The SVG path data is used exactly as published; only the fill is kept
from the source, except pure white (#FFFFFF) which is darkened so the
glyph stays visible on Pakra's cream icon badge.
Run manually to regenerate; CI does not fetch (drawables are committed).
"""
import os
import re
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "app/src/main/res/drawable")

SLUGS = [
    "python", "javascript", "typescript", "openjdk", "kotlin", "c",
    "cplusplus", "dotnet", "go", "rust", "php", "ruby", "swift", "dart",
    "html5", "css", "sass", "json", "xml", "yaml", "toml", "mysql",
    "gnubash", "lua", "perl", "r", "scala", "haskell", "elixir",
    "erlang", "clojure", "apachegroovy", "gradle", "markdown", "vuedotjs",
    "react", "svelte", "android", "docker", "git", "npm", "deno", "bun",
    "flutter", "angular", "laravel", "django", "spring", "unity",
    "godotengine", "linux", "apple", "sqlite", "postgresql", "mongodb",
    "androidstudio", "intellijidea",
]

TEMPLATE = """<?xml version="1.0" encoding="utf-8"?>
<!-- {title} logo. Source: Simple Icons (CC0 1.0),
     https://cdn.simpleicons.org/{slug} - path data as published. -->
<vector xmlns:android="http://schemas.android.com/apk/res/android"
    android:width="24dp"
    android:height="24dp"
    android:viewportWidth="24"
    android:viewportHeight="24">
    <path
        android:fillColor="{fill}"
        android:pathData="{path}" />
</vector>
"""


def main():
    os.makedirs(OUT, exist_ok=True)
    for slug in SLUGS:
        url = "https://cdn.simpleicons.org/" + slug
        req = urllib.request.Request(
            url, headers={"User-Agent": "PakraIconFetch/0.1"})
        svg = urllib.request.urlopen(req, timeout=20).read().decode("utf-8")
        fill = re.search(r'fill="([^"]+)"', svg).group(1)
        if fill.upper() == "#FFFFFF":
            fill = "#333333"
        title = re.search(r"<title>([^<]+)</title>", svg).group(1)
        path = re.search(r'<path d="([^"]+)"', svg).group(1)
        assert '"' not in path and "\n" not in path
        out = os.path.join(OUT, "ic_lang_" + slug + ".xml")
        with open(out, "w", encoding="utf-8") as f:
            f.write(TEMPLATE.format(title=title, slug=slug, fill=fill, path=path))
        print("wrote", os.path.relpath(out, ROOT), title, fill)


if __name__ == "__main__":
    main()
