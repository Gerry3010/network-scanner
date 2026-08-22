#!/usr/bin/env bash
#
# Baut "Network Scanner.app" - ein doppelklickbares macOS-Bundle, das den
# Scanner in einem eigenen, halbtransparenten Terminal-Fenster startet.
#
#   ./packaging/build-app.sh [ziel-verzeichnis]
#
set -euo pipefail

APP_NAME="Network Scanner"
BUNDLE_ID="com.gerry3010.network-scanner"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEST="${1:-$ROOT/dist}"
APP="$DEST/$APP_NAME.app"

echo "==> Baue Binary"
cd "$ROOT"
mkdir -p "$DEST"
go build -trimpath -ldflags "-s -w" -o "$DEST/.network-scanner-bin" .

echo "==> Lege Bundle an"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
mv "$DEST/.network-scanner-bin" "$APP/Contents/Resources/network-scanner"
chmod +x "$APP/Contents/Resources/network-scanner"

echo "==> Erzeuge Terminal-Profil"
python3 "$ROOT/packaging/make_profile.py" "$APP/Contents/Resources/NetworkScanner.terminal"

ICON_ENTRY=''
if [ -f "$ROOT/packaging/make_icon.js" ]; then
  echo "==> Erzeuge Icon"
  ICONSET="$DEST/AppIcon.iconset"
  rm -rf "$ICONSET"; mkdir -p "$ICONSET"
  SRC_PNG="$DEST/.icon-src.png"

  if osascript -l JavaScript "$ROOT/packaging/make_icon.js" "$SRC_PNG" >/dev/null; then
    # iconutil erwartet exakt diese Namen/Groessen
    for spec in "16 icon_16x16" "32 icon_16x16@2x" "32 icon_32x32" "64 icon_32x32@2x" \
                "128 icon_128x128" "256 icon_128x128@2x" "256 icon_256x256" \
                "512 icon_256x256@2x" "512 icon_512x512" "1024 icon_512x512@2x"; do
      set -- $spec
      sips -z "$1" "$1" "$SRC_PNG" --out "$ICONSET/$2.png" >/dev/null 2>&1
    done

    if iconutil -c icns "$ICONSET" -o "$APP/Contents/Resources/AppIcon.icns" 2>/dev/null; then
      ICON_ENTRY='<key>CFBundleIconFile</key><string>AppIcon</string>'
    else
      echo "    (iconutil fehlgeschlagen - Standard-Icon)"
    fi
  else
    echo "    (Icon-Rendering fehlgeschlagen - Standard-Icon)"
  fi
  rm -rf "$ICONSET" "$SRC_PNG"
fi

echo "==> Schreibe Info.plist"
cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleName</key><string>$APP_NAME</string>
    <key>CFBundleDisplayName</key><string>$APP_NAME</string>
    <key>CFBundleIdentifier</key><string>$BUNDLE_ID</string>
    <key>CFBundleVersion</key><string>0.2.0</string>
    <key>CFBundleShortVersionString</key><string>0.2.0</string>
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>CFBundleExecutable</key><string>launcher</string>
    $ICON_ENTRY
    <key>LSMinimumSystemVersion</key><string>11.0</string>
    <key>NSHighResolutionCapable</key><true/>
    <key>LSUIElement</key><true/>
</dict>
</plist>
PLIST

echo "==> Schreibe Launcher"
cat > "$APP/Contents/MacOS/launcher" <<'LAUNCHER'
#!/bin/bash
#
# Startet den Scanner in einem Terminal-Fenster mit dem mitgelieferten Profil.
#
set -euo pipefail

RES="$(cd "$(dirname "$0")/../Resources" && pwd)"
BIN="$RES/network-scanner"
WORK="${TMPDIR:-/tmp}"

# Terminal fuehrt CommandString immer durch die Shell aus - ein Pfad mit
# Leerzeichen (".../Network Scanner.app/...") wuerde dabei zerlegt. Deshalb
# zeigt das Profil auf ein Shim an einem Pfad ohne Leerzeichen, das den
# echten - hier korrekt gequoteten - Binaerpfad ausfuehrt.
SHIM="$WORK/network-scanner-run.sh"
printf '#!/bin/bash\nexec %q "$@"\n' "$BIN" > "$SHIM"
chmod +x "$SHIM"

# Der Profilname im Terminal-Menue folgt dem Dateinamen.
PROFILE="$WORK/Network Scanner.terminal"
cp "$RES/NetworkScanner.terminal" "$PROFILE"
/usr/libexec/PlistBuddy -c "Add :CommandString string ${SHIM}" "$PROFILE" >/dev/null

open -a Terminal "$PROFILE"
osascript -e 'tell application "Terminal" to activate' >/dev/null 2>&1 || true
LAUNCHER
chmod +x "$APP/Contents/MacOS/launcher"

# Ad-hoc-Signatur, sonst meckert Gatekeeper bei jedem Start ueber ein
# "beschaedigtes" Bundle, weil die Struktur nach dem Bauen veraendert wurde.
echo "==> Signiere ad-hoc"
codesign --force --deep --sign - "$APP" 2>/dev/null && echo "    signiert" || echo "    (Signatur uebersprungen)"

echo
echo "Fertig: $APP"
