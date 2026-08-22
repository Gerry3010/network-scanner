#!/usr/bin/env python3
"""Erzeugt das Terminal.app-Profil für die Network-Scanner-App.

Terminal speichert Farben und Fonts als NSKeyedArchiver-Blobs im Profil-Plist.
Die lassen sich nicht von Hand schreiben, deshalb werden sie hier über die
ObjC-Bridge von JavaScript for Automation (JXA) erzeugt.
"""

import base64
import plistlib
import subprocess
import sys

_JXA_COLOR = """
ObjC.import("AppKit");
var c = $.NSColor.colorWithCalibratedRedGreenBlueAlpha({r}, {g}, {b}, {a});
$.NSKeyedArchiver.archivedDataWithRootObject(c).base64EncodedStringWithOptions(0).js
"""

_JXA_FONT = """
ObjC.import("AppKit");
var f = $.NSFont.fontWithNameSize("{name}", {size});
if (f.isNil()) {{ f = $.NSFont.fontWithNameSize("Menlo-Regular", {size}); }}
$.NSKeyedArchiver.archivedDataWithRootObject(f).base64EncodedStringWithOptions(0).js
"""


def _archive(script):
    result = subprocess.run(
        ["osascript", "-l", "JavaScript", "-e", script],
        capture_output=True, text=True, check=True,
    )
    return base64.b64decode(result.stdout.strip())


def color(r, g, b, a=1.0):
    """Archiviert eine kalibrierte RGBA-Farbe. Kalibriert statt sRGB, weil
    sRGB das ICC-Profil einbettet und das Blob auf ~3,5 KB aufbläht."""
    return _archive(_JXA_COLOR.format(r=r, g=g, b=b, a=a))


def font(name, size):
    return _archive(_JXA_FONT.format(name=name, size=size))


def build_profile():
    return {
        "name": "Network Scanner",
        "type": "Window Settings",
        "ProfileCurrentVersion": 2.07,

        # Halbtransparenter, dunkler Hintergrund mit vollem Blur dahinter.
        # Der Alphawert steckt in der Farbe selbst, nicht in einem eigenen Key.
        "BackgroundColor": color(0.04, 0.05, 0.08, 0.72),
        "BackgroundBlur": 1.0,

        # Inaktive Fenster treten weiter zurück, behalten aber den Blur.
        "BackgroundSettingsForInactiveWindows": True,
        "BackgroundAlphaInactive": 0.55,
        "BackgroundBlurInactive": 1.0,

        "TextColor": color(0.88, 0.91, 0.95),
        "TextBoldColor": color(1.0, 1.0, 1.0),
        "CursorColor": color(0.35, 0.85, 0.75),
        "SelectionColor": color(0.20, 0.35, 0.55),

        "Font": font("SFMono-Regular", 13),
        "FontAntialias": True,

        # Groß genug für die Split-View der TUI
        "columnCount": 120,
        "rowCount": 40,

        "ShowWindowSettingsNameInTitle": False,
    }


def main():
    if len(sys.argv) != 2:
        print("Usage: make_profile.py <ausgabe.terminal>", file=sys.stderr)
        return 1

    with open(sys.argv[1], "wb") as fh:
        plistlib.dump(build_profile(), fh)

    print(f"Profil geschrieben: {sys.argv[1]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
