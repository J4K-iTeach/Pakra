#!/usr/bin/env python3
"""Fetch real language logos for Pakra file icons.

Source: Simple Icons, https://simpleicons.org (CC0 1.0),
fetched from https://cdn.simpleicons.org/{slug} and stored as Android
vector drawables in app/src/main/res/drawable/ic_lang_<slug>.xml.
The SVG path data is used exactly as published. Fills are kept from the
source except RECOLOR below: near-black brand fills (invisible on the
dark #171114 theme) and near-white/light fills (invisible on the light
#FFFBF2 theme) are replaced with mid-tone brand-true colors visible on
both themes. Keep RECOLOR in sync with the committed drawables.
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

RECOLOR = {
    "android": "#2EA563",
    "androidstudio": "#2EA563",
    "angular": "#DD0031",
    "apple": "#8A8A8A",
    "bun": "#B7791F",
    "c": "#8592A1",
    "cplusplus": "#1265A3",
    "css": "#7A4EA6",
    "deno": "#8A8A8A",
    "django": "#2F9E6E",
    "dotnet": "#6644D9",
    "elixir": "#8847B9",
    "erlang": "#B52850",
    "flutter": "#1664A3",
    "gnubash": "#4CA524",
    "go": "#009DC5",
    "gradle": "#17809E",
    "haskell": "#675A8C",
    "intellijidea": "#FE2857",
    "javascript": "#A39314",
    "json": "#8A8A8A",
    "linux": "#B38D1A",
    "lua": "#5A67D8",
    "markdown": "#8A8A8A",
    "openjdk": "#D97706",
    "react": "#469DB5",
    "rust": "#B87333",
    "spring": "#62A139",
    "sqlite": "#0F80CC",
    "toml": "#9F4728",
    "unity": "#757575",
    "vuedotjs": "#43A378",
    "xml": "#0864AF",
}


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
        if slug in RECOLOR:
            fill = RECOLOR[slug]
        elif fill.upper() == "#FFFFFF":
            fill = "#757575"
        title = re.search(r"<title>([^<]+)</title>", svg).group(1)
        path = re.search(r'<path d="([^"]+)"', svg).group(1)
        assert '"' not in path and "\n" not in path
        out = os.path.join(OUT, "ic_lang_" + slug + ".xml")
        with open(out, "w", encoding="utf-8") as f:
            f.write(TEMPLATE.format(title=title, slug=slug, fill=fill, path=path))
        print("wrote", os.path.relpath(out, ROOT), title, fill)


if __name__ == "__main__":
    main()
