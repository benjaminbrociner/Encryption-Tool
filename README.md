# Encryption-Tool (Crypto Vault)

A small desktop tool that locks any file with a password and unlocks it again.
Encrypting `report.pdf` creates `report.pdf.vault`. On Linux, double-clicking a
`.vault` file asks for the password and opens the unlocked file.

![Crypto Vault main menu](docs/screenshot.png)

## Features

- Encrypt and decrypt any file type from a simple window
- Double-click a `.vault` file to unlock it (Linux, after running the installer)
- Optional terminal menu with `--cli`
- Asks before overwriting an existing file
- Never leaves a half-written file: output is written to a temporary file and
  renamed into place only when complete, so a failure keeps the old file intact
- Vaults and unlocked files are readable only by your user account (mode 600)
- Clear error messages for unreadable files, read-only folders and full disks
- Offers to delete the unencrypted original after encrypting

## Encryption design

| Part | Choice |
|---|---|
| Cipher | AES-256-GCM (authenticated encryption: a wrong password or any change to the file is detected) |
| Key derivation | PBKDF2-HMAC-SHA256, 480,000 iterations, 32-byte key |
| Salt | 16 random bytes, new for every file |
| Nonce | 12 random bytes, new for every file |
| Library | [`cryptography`](https://cryptography.io/) |

The password is never stored. Each file gets its own salt, so the same password
produces a different key for every file.

### `.vault` file layout

```
+-----------+------------+---------------------------------------------+
| salt      | nonce      | ciphertext + 16-byte GCM authentication tag |
| 16 bytes  | 12 bytes   | (same length as the original) + 16 bytes    |
+-----------+------------+---------------------------------------------+
```

A `.vault` file is always 44 bytes larger than the original.

## Run from source

Requires Python 3.9+ with Tk.

```bash
pip install cryptography
# Debian/Ubuntu, if tkinter is missing:
sudo apt install python3-tk

python3 InstantENCDEC.py                 # graphical menu
python3 InstantENCDEC.py notes.txt.vault # unlock one file directly
python3 InstantENCDEC.py --cli           # terminal menu
```

## Install on Linux (prebuilt binary)

1. Download `dist/InstantENCDEC` and `install_linux.sh` onto your Desktop.
2. Run this in a terminal on your Desktop:

```bash
chmod +x install_linux.sh
./install_linux.sh
```

This registers the `.vault` file type and sets `~/Desktop/InstantENCDEC` as the
app that opens it.

### Building the binary yourself

```bash
pip install cryptography pyinstaller
pyinstaller --onefile InstantENCDEC.py   # output: dist/InstantENCDEC
```

## Limitations

- **Forgotten passwords cannot be recovered.** Encryption asks for the password
  twice, but there is no reset.
- **Deleting the original is not secure erasure.** The tool removes the file
  normally, so its contents may still be recoverable from the disk, especially
  on SSDs. Use full-disk encryption if that matters.
- **Unlocked files are plain files.** After decrypting, the unencrypted file
  stays on disk until you delete it.
- **Whole files are loaded into memory**, so very large files need enough RAM.
