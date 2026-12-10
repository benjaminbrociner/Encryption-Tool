# Encryption-Tool (Crypto Vault)

![license: MIT](https://img.shields.io/badge/license-MIT-green) ![python: 3.9+](https://img.shields.io/badge/python-3.9+-blue) ![release: v1.0.0](https://img.shields.io/badge/release-v1.0.0-informational)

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
| Key derivation | Argon2id: 64 MiB memory, 3 passes, 4 lanes, 32-byte key. If the installed `cryptography` has no Argon2id (before version 44), scrypt with N=2^17, r=8, p=1 |
| Salt | 16 random bytes, new for every file |
| Nonce | 12 random bytes, new for every file |
| Header | Format version, KDF and its parameters, salt and nonce. The whole header is authenticated as GCM associated data |
| Password | At least 12 characters for new vaults |
| Library | [`cryptography`](https://cryptography.io/) |

The password is never stored. Each file gets its own salt, so the same password
produces a different key for every file. Both key derivation functions are
memory-hard, which makes guessing passwords on GPUs expensive.

### `.vault` file layout (version 2)

```
offset  size  field
     0     4  magic "CVLT"
     4     1  format version (2)
     5     1  KDF: 1 = Argon2id, 2 = scrypt
     6    12  KDF parameters, three big-endian uint32
              Argon2id: memory (KiB), passes, lanes
              scrypt:   log2(N), r, p
    18    16  salt
    34    12  nonce
    46     n  ciphertext (same length as the original)
  46+n    16  GCM authentication tag
```

A version 2 vault is always 62 bytes larger than the original. Bytes 0 to 45
are passed to AES-GCM as associated data, so changing any of them makes
decryption fail. When opening a vault, KDF parameters are checked against upper
limits before use, so a crafted file cannot make the tool allocate gigabytes of
memory.

**Older vaults.** Vaults made by version 1 of the tool have no header (salt,
nonce, then ciphertext) and use PBKDF2-HMAC-SHA256 with 480,000 iterations.
They still open: the tool recognises a version 2 vault by its header and
otherwise reads the file as version 1. Encrypting the file again produces a
version 2 vault.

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
3. Choose a password of at least 12 characters and type it a second time to confirm.
4. `yourfile.ext.vault` (for example `report.pdf.vault`) is created next to the
   original. The app then asks whether to delete the unencrypted original. Say
   no until you have checked that the vault opens with your password.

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
pip install "cryptography>=44"   # 44 or newer adds Argon2id

python3 InstantENCDEC.py                 # graphical menu
python3 InstantENCDEC.py notes.txt.vault # unlock one file directly
python3 InstantENCDEC.py --cli           # terminal menu (files are still picked in a file browser)
```

### Running the tests

```bash
python3 -m unittest discover -s tests -v
```

The tests cover the version 2 round trip with both KDFs, decryption of
version 1 vaults, tampered headers and ciphertext, truncated files, wrong
passwords and the password length rule. They do not need Tk.

### Building the binary yourself

Inside the same virtual environment:

```bash
pip install pyinstaller
pyinstaller --onefile InstantENCDEC.py   # output: dist/InstantENCDEC
```

Releases are built the same way by GitHub Actions (`.github/workflows/release.yml`)
whenever a version tag is pushed, and each release includes a SHA-256 checksum
(`InstantENCDEC.sha256`).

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
