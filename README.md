# Encryption-Tool (Crypto Vault)

A small desktop tool that locks any file with a password and unlocks it again.
Encrypting `report.pdf` creates `report.pdf.vault`. On Linux, double-clicking a
`.vault` file asks for the password and opens the unlocked file.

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

## Install on Linux (prebuilt binary)

The prebuilt binary is for 64-bit (x86-64) Linux and needs no Python.

1. Download `InstantENCDEC` from the latest
   [release](https://github.com/benjaminbrociner/Encryption-Tool/releases/latest)
   and `install_linux.sh` from this repo, and put both on your
   Desktop (`~/Desktop`). The binary must stay there, because the installer
   points the `.vault` file type at `~/Desktop/InstantENCDEC`.
2. Open a terminal in your Desktop folder and run:

```bash
chmod +x install_linux.sh
./install_linux.sh
```

The installer registers the `.vault` file type for your user only (no `sudo`)
and makes the binary executable.

## How to use it

**Encrypt a file**

1. Start the app by running `~/Desktop/InstantENCDEC` in a terminal.
2. Click **Encrypt a File** and pick the file.
3. Choose a password and type it a second time to confirm.
4. `yourfile.vault` is created next to the original. The app then asks whether
   to delete the unencrypted original. Say no until you have checked that the
   vault opens with your password.

**Decrypt a file**

- Double-click the `.vault` file and enter the password. The unlocked file is
  saved next to the vault (`report.pdf.vault` becomes `report.pdf`) and opens
  in its usual app.
- Or start the app, click **Decrypt a Vault**, and pick the file.

The vault itself is kept after decrypting, so you can delete the unlocked copy
when you are done with it.

## Run from source

Use this on systems where the prebuilt binary does not run. It needs Python 3.9+
with Tk. The double-click integration and auto-opening of unlocked files work on
Linux only.

```bash
git clone https://github.com/benjaminbrociner/Encryption-Tool.git
cd Encryption-Tool

# Debian/Ubuntu: Tk is a separate package
sudo apt install python3-tk python3-venv

python3 -m venv .venv
source .venv/bin/activate
pip install cryptography

python3 InstantENCDEC.py                 # graphical menu
python3 InstantENCDEC.py notes.txt.vault # unlock one file directly
python3 InstantENCDEC.py --cli           # terminal menu (files are still picked in a file browser)
```

### Building the binary yourself

Inside the same virtual environment:

```bash
pip install pyinstaller
pyinstaller --onefile InstantENCDEC.py   # output: dist/InstantENCDEC
```

## Uninstall (Linux)

```bash
rm ~/.local/share/applications/cryptovault.desktop
rm ~/.local/share/mime/packages/x-vault.xml
update-mime-database ~/.local/share/mime
update-desktop-database ~/.local/share/applications
rm ~/Desktop/InstantENCDEC
```

Your `.vault` files are not touched. Keep a copy of the app if you still need
to open them.

## Limitations

- **Forgotten passwords cannot be recovered.** Encryption asks for the password
  twice, but there is no reset.
- **Deleting the original is not secure erasure.** The tool removes the file
  normally, so its contents may still be recoverable from the disk, especially
  on SSDs. Use full-disk encryption if that matters.
- **Unlocked files are plain files.** After decrypting, the unencrypted file
  stays on disk until you delete it.
- **Whole files are loaded into memory**, so very large files need enough RAM.

## License

[MIT](LICENSE)
