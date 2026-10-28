#!/bin/bash
# Build script for macOS
# Creates a standalone executable with bundled nmap

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
BUILD_DIR="$PROJECT_DIR/dist"
BINARIES_DIR="$PROJECT_DIR/binaries/macos"

echo "=========================================="
echo "  CybX NetworkLens - macOS Build"
echo "=========================================="

# Check for Python
if ! command -v python3 &> /dev/null; then
    echo "[!] Python 3 is required but not installed."
    exit 1
fi

# ============================================================
# Tk version check. Tk older than 8.6.13 has a bug on macOS 13 and
# later where buttons, radio buttons and menus need two or more
# clicks to respond - the app looks broken. Anaconda's Python ships
# 8.6.12. Refuse to build with it; python.org's installer and
# Homebrew's python-tk both carry a fixed Tk.
# ============================================================
TK_VERSION="$(python3 -c 'import tkinter; print(tkinter.Tcl().eval("info patchlevel"))' 2>/dev/null || echo none)"
case "$TK_VERSION" in
    none)
        echo "[!] This python3 has no tkinter. Use python.org's Python or: brew install python-tk@3.12"
        exit 1 ;;
    8.6.[0-9]|8.6.1[0-2])
        echo "[!] This python3 bundles Tk $TK_VERSION. Tk older than 8.6.13 makes buttons need"
        echo "    repeated clicks on recent macOS, so the app would feel broken."
        echo "    Build with a Python that has a newer Tk, e.g.:"
        echo "        brew install python-tk@3.12"
        echo "        PATH=\"/opt/homebrew/opt/python@3.12/libexec/bin:\$PATH\" ./build/build_macos.sh"
        echo "    or install Python from https://www.python.org/downloads/ (bundles Tk 8.6.13+)."
        echo "    (python3 here: $(command -v python3))"
        exit 1 ;;
esac
echo "[*] Tk $TK_VERSION ($(command -v python3))"

# Create virtual environment if needed
if [ ! -d "$PROJECT_DIR/venv" ]; then
    echo "[*] Creating virtual environment..."
    python3 -m venv "$PROJECT_DIR/venv"
fi

# Activate virtual environment
source "$PROJECT_DIR/venv/bin/activate"

# Install dependencies
echo "[*] Installing dependencies..."
pip install -r "$PROJECT_DIR/requirements.txt"

# Create binaries directory
mkdir -p "$BINARIES_DIR"

# ============================================================
# Bundle nmap - binary, data files AND libraries.
#
# Copying the nmap binary alone is not enough twice over: nmap
# needs its data directory (nselib/, scripts/, nmap-services,
# ...) or it aborts at startup, and the Homebrew binary links
# against Homebrew libraries by absolute path, so it won't start
# on a Mac without Homebrew. bundle_nmap_macos.sh handles all of
# it and refuses to leave an incomplete bundle behind.
# ============================================================
if [ -f "$BINARIES_DIR/nmap" ] && [ -f "$BINARIES_DIR/nse_main.lua" ] && [ -d "$BINARIES_DIR/lib" ]; then
    echo "[*] Using the nmap already bundled in $BINARIES_DIR"
    echo "    (delete that folder's contents to re-bundle from Homebrew)"
else
    if ! command -v nmap &> /dev/null; then
        echo "[!] nmap is not installed on this Mac, so there is nothing to bundle."
        echo "    Install it, then run this script again:"
        echo "        brew install nmap"
        exit 1
    fi
    "$SCRIPT_DIR/bundle_nmap_macos.sh"
fi

cd "$PROJECT_DIR"

# ============================================================
# Build 1: CLI binary
# ============================================================
echo "[*] Building CLI executable (networklens)..."
pyinstaller \
    --name networklens \
    --onefile \
    --console \
    --noconfirm \
    --clean \
    --add-data "config:config" \
    --add-data "binaries:binaries" \
    --add-data "installers:installers" \
    --add-data "packaging/icon:packaging/icon" \
    --collect-all sv_ttk \
    --hidden-import gui \
    --hidden-import local_analyzer \
    --hidden-import selftest \
    --hidden-import truststore \
    --paths src \
    src/main.py

# ============================================================
# Build 2: GUI .app bundle (windowed, onedir)
#
# A folder-style bundle, not --onefile: a one-file app unpacks itself
# into a temp folder on every launch (slow, and that folder is what
# the elevated relaunch lost when the launcher exited), and
# PyInstaller is retiring one-file .app bundles anyway.
# ============================================================
echo ""
echo "[*] Building GUI app bundle (networklens-gui.app)..."
pyinstaller \
    --name networklens-gui \
    --onedir \
    --windowed \
    --icon packaging/icon/icon.icns \
    --noconfirm \
    --clean \
    --add-data "config:config" \
    --add-data "binaries:binaries" \
    --add-data "installers:installers" \
    --add-data "packaging/icon:packaging/icon" \
    --collect-all sv_ttk \
    --hidden-import local_analyzer \
    --hidden-import selftest \
    --hidden-import truststore \
    --paths src \
    src/gui.py

echo ""
echo "[*] Running build self-test (scans localhost, takes ~30s)..."
echo "    (runs from / so the bundle can't borrow Homebrew's nmap by accident)"
echo ""
# The file-presence checks above only catch problems someone thought to list.
# Running the binary we just built catches the rest: if it can scan localhost
# end to end, the bundle is good.
if ! (cd / && "$BUILD_DIR/networklens" --self-test); then
    echo ""
    echo "[!] The build completed but the executable cannot scan."
    echo "[!] Read the self-test output above - it names what is missing."
    echo "[!] Do NOT ship this build."
    exit 1
fi

# ============================================================
# Package: a DMG with the app, an Applications shortcut, the CLI
# and a READ ME - the usual drag-to-install download.
# ============================================================
VERSION="$(python3 "$PROJECT_DIR/src/version.py")"
ARCH="$(uname -m)"
DMG="$BUILD_DIR/CybXNetworkLens-$VERSION-macos-$ARCH.dmg"
STAGE="$(mktemp -d)"
cp -R "$BUILD_DIR/networklens-gui.app" "$STAGE/CybX NetworkLens.app"
# The CLI also rides inside the bundle: scheduled scans run it from there,
# and it survives the drag to Applications (the loose copy below is for the
# PATH / Homebrew's `binary` stanza).
cp "$BUILD_DIR/networklens" "$STAGE/CybX NetworkLens.app/Contents/MacOS/networklens"
# Adding a file to a signed bundle breaks its seal, and macOS reports a
# bundle with a broken seal as "damaged and can't be opened" - with no
# "Open Anyway" escape hatch. Re-sign (ad hoc, same as PyInstaller does)
# after the copy, then prove the result verifies; the build fails otherwise.
codesign --force --deep --sign - "$STAGE/CybX NetworkLens.app"
if ! codesign --verify --deep --strict "$STAGE/CybX NetworkLens.app"; then
    echo "[!] The app bundle's code signature does not verify after re-signing."
    echo "    macOS would report it as damaged. Not packaging it."
    rm -rf "$STAGE"
    exit 1
fi
echo "[+] App bundle re-signed and verified."
cp "$BUILD_DIR/networklens" "$STAGE/networklens"
cp "$PROJECT_DIR/packaging/macos/READ ME FIRST.txt" "$STAGE/"
ln -s /Applications "$STAGE/Applications"
rm -f "$DMG"
# hdiutil create fails intermittently ("Resource busy") on busy machines and
# on GitHub's macOS runners; a retry a few seconds later goes through.
attempt=1
until hdiutil create -volname "CybX NetworkLens $VERSION" -srcfolder "$STAGE" -ov -format UDZO "$DMG"; do
    if [ "$attempt" -ge 5 ]; then
        echo "[!] hdiutil create failed $attempt times; no disk image was written."
        rm -rf "$STAGE"
        exit 1
    fi
    attempt=$((attempt + 1))
    echo "[*] hdiutil create failed, retrying ($attempt/5)..."
    sleep 5
done
rm -rf "$STAGE"
echo "[+] Disk image: $DMG"

echo ""
echo "=========================================="
echo "  Build Complete!"
echo "=========================================="
echo ""
echo "Disk image (give this to users): $DMG"
echo "CLI executable: $BUILD_DIR/networklens"
echo "GUI app bundle: $BUILD_DIR/networklens-gui.app"
echo ""
echo "CLI usage (needs sudo for SYN scan / OS detection):"
echo "  sudo $BUILD_DIR/networklens --target 192.168.1.0/24"
echo ""
echo "GUI usage:"
echo "  open $BUILD_DIR/networklens-gui.app"
echo "  (Note: macOS does not auto-elevate — to scan with SYN/OS detection,"
echo "   launch from Terminal with: sudo $BUILD_DIR/networklens-gui.app/Contents/MacOS/networklens-gui)"
echo ""
echo "The bundled nmap is for this Mac's CPU ($(uname -m)) only; build on an"
echo "Intel Mac for Intel users. Unsigned: first launch needs right-click > Open."
echo ""
