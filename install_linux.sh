#!/usr/bin/env bash

echo "=========================================="
echo "   Crypto Vault Linux Installation Script "
echo "=========================================="

# 1. Teach the OS what a .vault file is (MIME type registration)
echo "[*] Step 1: Registering .vault file extension..."
mkdir -p ~/.local/share/mime/packages/

cat << 'EOF' > ~/.local/share/mime/packages/x-vault.xml
<?xml version="1.0" encoding="UTF-8"?>
<mime-info xmlns="http://www.freedesktop.org/standards/shared-mime-info">
    <mime-type type="application/x-vault">
        <comment>Crypto Vault File</comment>
        <glob pattern="*.vault"/>
    </mime-type>
</mime-info>
EOF

# Update the local MIME database to apply the new file type rule
update-mime-database ~/.local/share/mime


# 2. Create the desktop launcher file pointing to the new compiled binary name
echo "[*] Step 2: Creating application registry entry..."
mkdir -p ~/.local/share/applications/

cat << EOF > ~/.local/share/applications/cryptovault.desktop
[Desktop Entry]
Name=Crypto Vault Decryptor
Exec=$HOME/Desktop/InstantENCDEC "%f"
Terminal=false
Type=Application
NoDisplay=true
MimeType=application/x-vault;
EOF


# 3. Secure correct execution permissions for the new binary name
echo "[*] Step 3: Setting executable permissions..."
chmod +x ~/.local/share/applications/cryptovault.desktop

# Check if the renamed binary is on the desktop yet, and fix permissions if it is
if [ -f "$HOME/Desktop/InstantENCDEC" ]; then
    chmod +x "$HOME/Desktop/InstantENCDEC"
    echo "[+] Successfully granted execute permission to the InstantENCDEC app binary."
else
    echo "[-] Note: 'InstantENCDEC' binary not found on Desktop yet. Remember to place it there."
fi


# 4. Refresh databases and lock in the final defaults
echo "[*] Step 4: Finalizing system file associations..."
update-desktop-database ~/.local/share/applications/
xdg-mime default cryptovault.desktop application/x-vault

echo "------------------------------------------"
echo "[+] Success! Instant Crypto Vault is fully deployed."
echo "    Double-clicking any .vault file will now launch your decryption prompt."
echo "=========================================="
