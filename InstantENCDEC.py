#!/usr/bin/env python3
"""Crypto Vault: password-based file encryption with AES-256-GCM.

Usage:
    InstantENCDEC.py               open the graphical menu
    InstantENCDEC.py FILE.vault    unlock one vault (used by the double-click launcher)
    InstantENCDEC.py --cli         use the terminal menu instead of the window
"""
import os
import sys
import argparse
import getpass
import tkinter as tk
from tkinter import simpledialog, messagebox, filedialog
import subprocess
import tempfile

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

VAULT_EXT = ".vault"
SALT_SIZE = 16
NONCE_SIZE = 12


def generate_salt() -> bytes:
    return os.urandom(SALT_SIZE)


def derive_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=480000,
    )
    return kdf.derive(password.encode('utf-8'))


def vault_path_for(file_path: str) -> str:
    """Where encrypt_file() writes its output."""
    return file_path + VAULT_EXT


def decrypted_path_for(encrypted_file_path: str) -> str:
    """Where decrypt_file() writes its output.

    Only the trailing ".vault" is removed, so folder names and the rest of the
    file name are left alone (notes.txt.vault -> notes.txt). A file without the
    extension gets ".decrypted" appended so the vault itself is never overwritten.
    """
    if encrypted_file_path.endswith(VAULT_EXT):
        return encrypted_file_path.removesuffix(VAULT_EXT)
    return encrypted_file_path + ".decrypted"


def write_private_atomic(path: str, *chunks: bytes):
    """Write a file readable only by the owner, replacing any old file in one step.

    The data goes to a temporary file in the same folder first and is renamed
    over the destination only once it is fully on disk, so a failed write (disk
    full, permission error) leaves any existing file untouched. mkstemp creates
    the file with mode 0600, and the rename keeps that mode.
    """
    directory = os.path.dirname(os.path.abspath(path))
    try:
        fd, tmp_path = tempfile.mkstemp(dir=directory, prefix=".cryptovault-", suffix=".tmp")
    except OSError as e:
        # Report the file the user asked for, not the temporary name
        raise OSError(e.errno, e.strerror, path) from e
    try:
        with os.fdopen(fd, 'wb') as f:
            for chunk in chunks:
                f.write(chunk)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except FileNotFoundError:
            pass
        raise


def error_message(exc: Exception) -> str:
    """Turn an exception from encrypt_file/decrypt_file into a short message."""
    if isinstance(exc, (InvalidTag, ValueError)):
        return "Incorrect password or corrupted file."
    if isinstance(exc, OSError):
        name = os.path.basename(exc.filename) if exc.filename else "the file"
        return f"Could not access {name}: {exc.strerror or exc}"
    return str(exc) or type(exc).__name__


def encrypt_file(file_path: str, password: str):
    with open(file_path, 'rb') as f:
        plaintext = f.read()

    salt = generate_salt()
    iv = os.urandom(NONCE_SIZE)
    key = derive_key(password, salt)

    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce=iv, data=plaintext, associated_data=None)

    encrypted_file_path = vault_path_for(file_path)
    write_private_atomic(encrypted_file_path, salt, iv, ciphertext)

    return encrypted_file_path


def decrypt_file(encrypted_file_path: str, password: str):
    with open(encrypted_file_path, 'rb') as f:
        file_data = f.read()

    salt = file_data[:SALT_SIZE]
    iv = file_data[SALT_SIZE:SALT_SIZE + NONCE_SIZE]
    ciphertext = file_data[SALT_SIZE + NONCE_SIZE:]

    key = derive_key(password, salt)
    aesgcm = AESGCM(key)

    # No try/except here so the caller can show its own error message
    plaintext = aesgcm.decrypt(nonce=iv, data=ciphertext, associated_data=None)

    original_file_path = decrypted_path_for(encrypted_file_path)
    write_private_atomic(original_file_path, plaintext)

    return original_file_path


# --- Graphical helpers ---

def gui_confirm_overwrite(path: str) -> bool:
    if not os.path.exists(path):
        return True
    return messagebox.askyesno(
        "File already exists",
        f"{os.path.basename(path)} already exists.\n\nOverwrite it?",
        icon='warning', default='no',
    )


def gui_ask_new_password(file_name: str):
    """Ask for a new password twice. Returns None if cancelled or mismatched."""
    pwd = simpledialog.askstring("Encrypt", f"Create Password for {file_name}:", show='*')
    if not pwd:
        return None
    again = simpledialog.askstring("Encrypt", "Type the password again:", show='*')
    if again != pwd:
        messagebox.showerror("Error", "Passwords did not match. Nothing was encrypted.")
        return None
    return pwd


def gui_offer_delete_original(file_path: str):
    if messagebox.askyesno(
        "Delete original?",
        f"{os.path.basename(file_path)} is still on disk unencrypted.\n\n"
        "Delete it now? Keep it if you have not tested the password yet.",
        icon='warning', default='no',
    ):
        try:
            os.remove(file_path)
        except OSError as e:
            messagebox.showerror("Error", f"Could not delete the original.\n\n{error_message(e)}")


# --- Modes ---

def run_open_file_mode(clicked_file: str):
    """Unlock one vault. This is what runs when a .vault file is double-clicked."""
    root = tk.Tk()
    root.withdraw()

    if not (clicked_file.endswith(VAULT_EXT) and os.path.exists(clicked_file)):
        messagebox.showerror("Crypto Vault", f"Not a .vault file:\n{clicked_file}")
        return

    file_name = os.path.basename(clicked_file)
    user_password = simpledialog.askstring(
        title="Crypto Vault",
        prompt=f"Unlocking: {file_name}\n\nEnter Master Password:",
        show='*'
    )
    if not user_password:
        return
    if not gui_confirm_overwrite(decrypted_path_for(clicked_file)):
        return

    try:
        decrypted_path = decrypt_file(clicked_file, user_password)
    except Exception as e:
        messagebox.showerror("Access Denied", f"Decryption Failed.\n{error_message(e)}")
        return

    messagebox.showinfo("Success", f"Vault Unlocked!\n\nSaved as: {os.path.basename(decrypted_path)}")
    # Open the file with the system's default app for its type
    if sys.platform.startswith('linux'):
        subprocess.call(['xdg-open', decrypted_path])


def run_gui():
    """Main menu window (no arguments)."""
    menu = tk.Tk()
    menu.title("Crypto Vault")
    menu.geometry("300x250")
    menu.eval('tk::PlaceWindow . center')  # Centers the window on your screen

    tk.Label(menu, text="=== Crypto Vault ===", font=("Helvetica", 14, "bold")).pack(pady=20)

    def gui_encrypt():
        menu.withdraw()  # Hide menu temporarily
        try:
            target_file = filedialog.askopenfilename(title="Select File to Encrypt")
            if not target_file or not gui_confirm_overwrite(vault_path_for(target_file)):
                return
            pwd = gui_ask_new_password(os.path.basename(target_file))
            if not pwd:
                return
            try:
                encrypt_file(target_file, pwd)
            except Exception as e:
                messagebox.showerror("Error", f"Encryption failed. Nothing was saved.\n\n{error_message(e)}")
                return
            messagebox.showinfo("Success", "File successfully encrypted into a .vault!")
            gui_offer_delete_original(target_file)
        finally:
            menu.deiconify()  # Bring menu back, even if something failed

    def gui_decrypt():
        menu.withdraw()
        try:
            target_vault = filedialog.askopenfilename(title="Select Vault to Unlock", filetypes=[("Vault Files", "*.vault")])
            if not target_vault:
                return
            pwd = simpledialog.askstring("Decrypt", f"Enter Password for {os.path.basename(target_vault)}:", show='*')
            if not pwd or not gui_confirm_overwrite(decrypted_path_for(target_vault)):
                return
            try:
                decrypt_file(target_vault, pwd)
                messagebox.showinfo("Success", "Vault successfully unlocked!")
            except Exception as e:
                messagebox.showerror("Error", f"Decryption failed.\n\n{error_message(e)}")
        finally:
            menu.deiconify()

    tk.Button(menu, text="🔒 Encrypt a File", command=gui_encrypt, width=20, height=2).pack(pady=5)
    tk.Button(menu, text="🔓 Decrypt a Vault", command=gui_decrypt, width=20, height=2).pack(pady=5)
    tk.Button(menu, text="❌ Exit", command=menu.destroy, width=20).pack(pady=5)

    menu.mainloop()


def cli_yes(question: str) -> bool:
    return input(f"{question} [y/N]: ").strip().lower() in ("y", "yes")


def run_cli():
    """Terminal menu (--cli). Files are still picked with the system file browser."""
    # One hidden root window so the file picker works cleanly
    root = tk.Tk()
    root.withdraw()

    while True:
        print("\n=== Welcome to the Crypto Vault ===")
        print("1. Encrypt a file (Opens File Browser)")
        print("2. Decrypt a file (Opens File Browser)")
        print("3. Exit")

        choice = input("\nSelect an option (1, 2, or 3): ").strip()

        if choice == '1':
            print("[*] Opening file browser... please select the file to encrypt.")
            target_file = filedialog.askopenfilename(title="Select File to Encrypt")
            if not target_file:
                print("[-] Operation cancelled.")
                continue

            vault = vault_path_for(target_file)
            if os.path.exists(vault) and not cli_yes(f"[!] {os.path.basename(vault)} already exists. Overwrite it?"):
                print("[-] Operation cancelled.")
                continue

            user_password = getpass.getpass(f"Create a master password for {os.path.basename(target_file)}: ")
            if not user_password:
                print("[-] Empty password. Operation cancelled.")
                continue
            if getpass.getpass("Type the password again: ") != user_password:
                print("[-] Passwords did not match. Nothing was encrypted.")
                continue

            print("[*] Encrypting...")
            try:
                encrypt_file(target_file, user_password)
            except Exception as e:
                print(f"[-] Encryption failed. Nothing was saved. {error_message(e)}")
                continue
            print(f"[+] Success! Saved {os.path.basename(vault)}")

            if cli_yes(f"[!] {os.path.basename(target_file)} is still on disk unencrypted. Delete it?"):
                try:
                    os.remove(target_file)
                    print("[+] Original deleted.")
                except OSError as e:
                    print(f"[-] Could not delete the original. {error_message(e)}")

        elif choice == '2':
            print("[*] Opening file browser... please select the .vault file.")
            target_vault = filedialog.askopenfilename(
                title="Select Vault to Unlock",
                filetypes=[("Vault Files", "*.vault"), ("All Files", "*.*")]
            )
            if not target_vault:
                print("[-] Operation cancelled.")
                continue

            out = decrypted_path_for(target_vault)
            if os.path.exists(out) and not cli_yes(f"[!] {os.path.basename(out)} already exists. Overwrite it?"):
                print("[-] Operation cancelled.")
                continue

            user_password = getpass.getpass(f"Enter the master password to unlock {os.path.basename(target_vault)}: ")
            try:
                decrypt_file(target_vault, user_password)
                print(f"[+] Success! Vault unlocked to {os.path.basename(out)}")
            except Exception as e:
                print(f"[-] Decryption Failed: {error_message(e)}")

        elif choice == '3':
            print("[*] Exiting Crypto Vault. Stay secure!")
            break

    root.destroy()


def main():
    parser = argparse.ArgumentParser(description="Encrypt and decrypt files with a password (AES-256-GCM).")
    parser.add_argument("file", nargs="?", help="a .vault file to unlock")
    parser.add_argument("--cli", action="store_true", help="use the terminal menu instead of the window")
    args = parser.parse_args()

    if args.cli:
        run_cli()
    elif args.file:
        run_open_file_mode(args.file)
    else:
        run_gui()


if __name__ == "__main__":
    main()
