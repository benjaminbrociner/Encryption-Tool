#!/usr/bin/env bash
# Registers the .vault file type for the current user so double-clicking a
# vault opens Crypto Vault. Writes only under ~/.local/share; no sudo needed.
set -euo pipefail

BIN="$HOME/Desktop/InstantENCDEC"
MIME_DIR="$HOME/.local/share/mime"
APP_DIR="$HOME/.local/share/applications"

die() { echo "[-] Error: $*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "'$1' was not found. Install your distribution's $2 package and run this again."; }

echo "=========================================="
echo "   Crypto Vault Linux Installation Script "
echo "=========================================="

need update-mime-database shared-mime-info
need update-desktop-database desktop-file-utils
need xdg-mime xdg-utils

# 1. Teach the OS what a .vault file is (MIME type registration)
echo "[*] Step 1: Registering .vault file extension..."
mkdir -p "$MIME_DIR/packages"

cat << 'XML' > "$MIME_DIR/packages/x-vault.xml"
<?xml version="1.0" encoding="UTF-8"?>
<mime-info xmlns="http://www.freedesktop.org/standards/shared-mime-info">
    <mime-type type="application/x-vault">
        <comment>Crypto Vault File</comment>
        <glob pattern="*.vault"/>
    </mime-type>
</mime-info>
XML

update-mime-database "$MIME_DIR"


# 2. Create the desktop launcher that opens .vault files with the binary
echo "[*] Step 2: Creating application registry entry..."
mkdir -p "$APP_DIR"

cat << DESKTOP > "$APP_DIR/cryptovault.desktop"
[Desktop Entry]
Name=Crypto Vault Decryptor
Exec="$BIN" %f
Terminal=false
Type=Application
NoDisplay=true
MimeType=application/x-vault;
DESKTOP


# 3. Make the binary executable, if it is already in place
echo "[*] Step 3: Checking the InstantENCDEC binary..."
BIN_READY=0
if [ -f "$BIN" ]; then
    chmod +x "$BIN"
    BIN_READY=1
    echo "[+] Found $BIN and made it executable."
else
    echo "[!] $BIN not found. Put the binary there, then run: chmod +x \"$BIN\""
fi


# 4. Refresh databases and make Crypto Vault the default for .vault files
echo "[*] Step 4: Finalizing system file associations..."
update-desktop-database "$APP_DIR"
mkdir -p "${XDG_CONFIG_HOME:-$HOME/.config}"   # xdg-mime writes mimeapps.list here
xdg-mime default cryptovault.desktop application/x-vault
# xdg-mime can fail without a non-zero exit code, so check the result
if [ "$(xdg-mime query default application/x-vault 2>/dev/null)" != "cryptovault.desktop" ]; then
    die "Could not make Crypto Vault the default app for .vault files (xdg-mime default failed)."
fi

echo "------------------------------------------"
if [ "$BIN_READY" -eq 1 ]; then
    echo "[+] Done. Double-clicking a .vault file now asks for its password."
else
    echo "[!] File type registered, but double-clicking a .vault file will not work"
    echo "    until the binary is at $BIN."
fi
echo "=========================================="
