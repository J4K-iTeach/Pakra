#!/usr/bin/env python3
"""Fetch Pakra's UI icons from Google's official Material Symbols set.

Style: Material Symbols Rounded, weight 500, fill 0, optical size 24 -
the premium rounded style used across Google's own apps, browsed at
https://fonts.google.com/icons . Material Symbols are licensed under
the Apache License 2.0 (Google LLC); see NOTICE.md.

Each icon is downloaded as the official Android vector drawable XML
that Google Fonts serves, the theme tint attribute is removed (the app
tints icons in code per theme), and an attribution comment is added.
No hand-drawn paths: every glyph is Google's published design.

Regenerate (needs network) with:
    python3 tools/fetch_material_icons.py
"""
import os
import re
import sys
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "app/src/main/res/drawable")
BASE = ("https://fonts.gstatic.com/s/i/short-term/release/"
        "materialsymbolsrounded/{name}/wght500/24px.xml")

# Pakra drawable -> Material Symbols name (fallbacks tried in order).
ICONS = {
    "ic_back": ["arrow_back"],
    "ic_check": ["check"],
    "ic_close": ["close"],
    "ic_code": ["code"],
    "ic_copy": ["content_copy"],
    "ic_cut": ["content_cut"],
    "ic_dots": ["more_vert"],
    "ic_edit": ["edit"],
    "ic_eye": ["visibility"],
    "ic_file": ["description", "draft"],
    "ic_file_code": ["code_blocks", "data_object"],
    "ic_folder": ["folder"],
    "ic_folder_open": ["folder_open"],
    "ic_info": ["info"],
    "ic_menu": ["menu"],
    "ic_new_file": ["note_add"],
    "ic_new_folder": ["create_new_folder"],
    "ic_paste": ["content_paste"],
    "ic_plus": ["add"],
    "ic_properties": ["list_alt", "list"],
    "ic_refresh": ["refresh"],
    "ic_search": ["search"],
    "ic_select_all": ["select_all"],
    "ic_settings": ["settings"],
    "ic_share": ["share"],
    "ic_sort": ["sort"],
    "ic_storage": ["storage", "sd_storage"],
    "ic_trash": ["delete"],
    "ic_archive": ["folder_zip", "inventory_2", "archive"],
    "ic_image": ["image"],
    "ic_video": ["movie", "smart_display"],
    "ic_audio": ["music_note", "audio_file"],
    "ic_apk": ["android", "apps"],
    "ic_pdf": ["picture_as_pdf"],
    "ic_phone": ["phone_android", "smartphone"],
    "ic_sd": ["sd_card", "memory"],
    "ic_cloud": ["cloud"],
    "ic_server": ["dns", "storage"],
    "ic_terminal": ["terminal"],
    "ic_download": ["download"],
    "ic_grid": ["grid_view", "apps"],
    "ic_list": ["view_list", "list"],
    "ic_home": ["home"],
    "ic_lock": ["lock"],
}


def fetch(name):
    request = urllib.request.Request(
        BASE.format(name=name),
        headers={"User-Agent": "Pakra icon fetch (Apache-2.0 icons)"})
    with urllib.request.urlopen(request, timeout=20) as response:
        return response.read().decode("utf-8")


def main():
    os.makedirs(OUT, exist_ok=True)
    failed = []
    for drawable, candidates in sorted(ICONS.items()):
        xml = None
        used = None
        for candidate in candidates:
            try:
                xml = fetch(candidate)
                used = candidate
                break
            except Exception as error:  # 404 -> try the fallback name
                print(f"  {candidate}: {error}")
        if xml is None or "<vector" not in xml:
            failed.append(drawable)
            print(f"FAIL {drawable}: no candidate downloaded")
            continue
        # The app tints icons in code; drop Google's theme tint so the
        # two never fight. Keep autoMirrored on directional icons.
        xml = re.sub(r"\s*android:tint=\"\?attr/colorControlNormal\"", "", xml)
        header = ("<!-- Material Symbols Rounded \"" + used + "\" "
                  "(Google, Apache License 2.0), weight 500, fill 0, "
                  "24px.\n     Source: https://fonts.google.com/icons "
                  "- fetched by tools/fetch_material_icons.py.\n"
                  "     White fill; tinted in code per theme. -->\n")
        xml = xml.replace("<vector", header + "<vector", 1)
        with open(os.path.join(OUT, drawable + ".xml"), "w",
                  encoding="utf-8") as handle:
            handle.write(xml)
        print(f"wrote {drawable}.xml  <-  {used}")
    print(len(ICONS) - len(failed), "icons fetched")
    if failed:
        print("FAILED:", ", ".join(failed))
        sys.exit(1)


if __name__ == "__main__":
    main()
