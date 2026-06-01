#!/usr/bin/env python3
import os
import sys
import getpass                                                                                          
import tkinter as tk
from tkinter import simpledialog, messagebox ,filedialog
import subprocess

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def generate_salt() -> bytes:
    return os.urandom(16)

def derive_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=480000,
    )
    return kdf.derive(password.encode('utf-8'))

def encrypt_file(file_path: str, password: str):
    with open(file_path, 'rb') as f:
        plaintext = f.read()

    salt = generate_salt()
    iv = os.urandom(12)
    key = derive_key(password, salt)

    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce=iv, data=plaintext, associated_data=None)

    encrypted_file_path = file_path + ".vault"
    with open(encrypted_file_path, 'wb') as f:
        f.write(salt)
        f.write(iv)
        f.write(ciphertext)

    return encrypted_file_path

def decrypt_file(encrypted_file_path: str, password: str):
    with open(encrypted_file_path, 'rb') as f:
        file_data = f.read()

    salt = file_data[:16]
    iv = file_data[16:28]
    ciphertext = file_data[28:]

    key = derive_key(password, salt)
    aesgcm = AESGCM(key)
    
    # We remove the try/except here so the GUI can catch the error instead
    plaintext = aesgcm.decrypt(nonce=iv, data=ciphertext, associated_data=None)

    original_file_path = encrypted_file_path.replace('.vault', '.decrypted')
    with open(original_file_path, 'wb') as f:
        f.write(plaintext)

    return original_file_path

# --- Execution Block ---
if __name__ == "__main__":
    
    # 1. DIRECT FILE CLICK MODE
    if len(sys.argv) > 1:
        clicked_file = sys.argv[1]
        
        if clicked_file.endswith('.vault') and os.path.exists(clicked_file):
            root = tk.Tk()
            root.withdraw() 
            
            file_name = os.path.basename(clicked_file)
            user_password = simpledialog.askstring(
                title="Crypto Vault", 
                prompt=f"Unlocking: {file_name}\n\nEnter Master Password:", 
                show='*'
            )
            
            if user_password:
                try:
                    decrypted_path = decrypt_file(clicked_file, user_password)
                    messagebox.showinfo("Success", f"Vault Unlocked!\n\nSaved as: {os.path.basename(decrypted_path)}")
                    
                    # --- NEW: AUTO-OPEN THE FILE ---
                    # This tells Linux to open the file using your default text editor/image viewer
                    if sys.platform.startswith('linux'):
                        subprocess.call(['xdg-open', decrypted_path])
                        
                except Exception as e:
                    messagebox.showerror("Access Denied", "Decryption Failed.\nIncorrect password or corrupted file.")
            
        sys.exit(0)


    # 2. MAIN MENU GUI MODE (When you click the Python script itself)
    def open_main_menu():
        menu = tk.Tk()
        menu.title("Crypto Vault")
        menu.geometry("300x250")
        menu.eval('tk::PlaceWindow . center') # Centers the window on your screen
        
        # Header text
        tk.Label(menu, text="=== Crypto Vault ===", font=("Helvetica", 14, "bold")).pack(pady=20)
        
        # Button Functions
        def gui_encrypt():
            menu.withdraw() # Hide menu temporarily
            target_file = filedialog.askopenfilename(title="Select File to Encrypt")
            if target_file:
                pwd = simpledialog.askstring("Encrypt", f"Create Password for {os.path.basename(target_file)}:", show='*')
                if pwd:
                    encrypt_file(target_file, pwd)
                    messagebox.showinfo("Success", "File successfully encrypted into a .vault!")
            menu.deiconify() # Bring menu back
            
        def gui_decrypt():
            menu.withdraw()
            target_vault = filedialog.askopenfilename(title="Select Vault to Unlock", filetypes=[("Vault Files", "*.vault")])
            if target_vault:
                pwd = simpledialog.askstring("Decrypt", f"Enter Password for {os.path.basename(target_vault)}:", show='*')
                if pwd:
                    try:
                        decrypt_file(target_vault, pwd)
                        messagebox.showinfo("Success", "Vault successfully unlocked!")
                    except Exception:
                        messagebox.showerror("Error", "Decryption failed. Wrong password or tampered file.")
            menu.deiconify()

        # Draw Buttons
        tk.Button(menu, text="🔒 Encrypt a File", command=gui_encrypt, width=20, height=2).pack(pady=5)
        tk.Button(menu, text="🔓 Decrypt a Vault", command=gui_decrypt, width=20, height=2).pack(pady=5)
        tk.Button(menu, text="❌ Exit", command=menu.destroy, width=20).pack(pady=5)
        
        menu.mainloop()

    # Launch the graphical menu
    open_main_menu()


    # 2. CLI MODE: Standard terminal menu if you just run 'python3 ENCDEC.py'
    while True:
        print("\n=== Welcome to the Crypto Vault ===")
        print("1. Encrypt a file (Opens File Browser)")
        print("2. Decrypt a file (Opens File Browser)")
        print("3. Exit")
        
        choice = input("\nSelect an option (1, 2, or 3): ")
        
        # We need a hidden root window for the file picker to work cleanly
        root = tk.Tk()
        root.withdraw()
        if choice == '1':
            print("[*] Opening file browser... please select the file to encrypt.")
            # This pops up a visual window asking the user to click a file!
            target_file = filedialog.askopenfilename(title="Select File to Encrypt")
            
            if target_file:  # If they actually selected a file and didn't hit cancel
                user_password = getpass.getpass(f"Create a master password for {os.path.basename(target_file)}: ")
                print(f"[*] Encrypting...")
                encrypt_file(target_file, user_password)
                print("[+] Success!")
            else:
                print("[-] Operation cancelled.")
                
        elif choice == '2':
            print("[*] Opening file browser... please select the .vault file.")
            # This pops up a browser that ONLY shows .vault files
            target_vault = filedialog.askopenfilename(
                title="Select Vault to Unlock",
                filetypes=[("Vault Files", "*.vault"), ("All Files", "*.*")]
            )
            
            if target_vault:
                user_password = getpass.getpass(f"Enter the master password to unlock {os.path.basename(target_vault)}: ")
                try:
                    decrypt_file(target_vault, user_password)
                    print("[+] Success! Vault unlocked.")
                except Exception:
                    print("[-] Decryption Failed: Incorrect password or corrupted file.")
            else:
                print("[-] Operation cancelled.")
                
        elif choice == '3':
            print("[*] Exiting Crypto Vault. Stay secure!")
            break