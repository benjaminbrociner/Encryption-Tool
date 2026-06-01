import os
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import getpass
import sys

def generate_salt() -> bytes:
    """Generates a secure, random 16-byte salt."""
    return os.urandom(16)

def derive_key(password: str, salt: bytes) -> bytes:
    """Derives a 32-byte AES key using PBKDF2."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=480000,
    )
    return kdf.derive(password.encode('utf-8'))

def encrypt_file(file_path: str, password: str):
    """
    Reads a file, generates cryptographic parameters, 
    encrypts the data using AES-256-GCM, and packages it securely.
    """
    # 1. Read the plaintext
    with open(file_path, 'rb') as f:
        plaintext = f.read()

    # 2. Generate Salt and IV
    salt = generate_salt()
    iv = os.urandom(12)

    # 3. Derive Key
    key = derive_key(password, salt)

    # 4. Encrypt Data
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce=iv, data=plaintext, associated_data=None)

    # 5. Package and Save (Salt + IV + Ciphertext)
    encrypted_file_path = file_path + ".vault"
    with open(encrypted_file_path, 'wb') as f:
        f.write(salt)
        f.write(iv)
        f.write(ciphertext)

    print(f"[+] Success! File encrypted and saved as: {encrypted_file_path}")



def decrypt_file(encrypted_file_path: str, password: str):
    """
    Reads an encrypted vault file, extracts the cryptographic parameters, 
    derives the key, and restores the original plaintext.
    """
    # 1. Read the packaged file
    with open(encrypted_file_path, 'rb') as f:
        file_data = f.read()

    # 2. Slice the file data into its components
    # Python slicing works like this: [start_index : end_index]
    salt = file_data[:16]       # The first 16 bytes
    iv = file_data[16:28]       # The next 12 bytes (16 to 28)
    ciphertext = file_data[28:] # Everything after the 28th byte

    # 3. Derive the key using the extracted salt
    key = derive_key(password, salt)

    # 4. Initialize the AES-GCM cipher and decrypt
    aesgcm = AESGCM(key)
    
    # We use a try/except block here. This is the magic of GCM mode!
    # If the password is wrong, OR if a hacker changed a single byte of the ciphertext,
    # the authentication tag check will fail and it will throw an exception.
    try:
        plaintext = aesgcm.decrypt(nonce=iv, data=ciphertext, associated_data=None)
    except Exception as e:
        print("[-] Decryption Failed: Incorrect password or corrupted file.")
        return

    # 5. Save the restored file (we will append .decrypted so it doesn't overwrite your original)
    original_file_path = encrypted_file_path.replace('.vault', '.decrypted')
    
    with open(original_file_path, 'wb') as f:
        f.write(plaintext)

    print(f"[+] Success! File decrypted and saved as: {original_file_path}")

    # --- Execution Block ---
# --- Execution Block ---
# --- Interactive Execution Block ---
# --- Interactive Execution Block ---
# --- Interactive Execution Block ---
if __name__ == "__main__":
    
    # The while loop keeps the program running until you type '3'
    while True:
        print("\n=== Welcome to the Crypto Vault ===")
        print("1. Encrypt a file")
        print("2. Decrypt a file")
        print("3. Exit")
        
        choice = input("\nSelect an option (1, 2, or 3): ")
        
        if choice == '1':
            target_file = input("Enter the exact name of the file to encrypt: ")
            if os.path.exists(target_file):
                # getpass hides the text while the user types
                user_password = getpass.getpass("Create a master password for this vault: ")
                print(f"[*] Encrypting {target_file}...")
                encrypt_file(target_file, user_password)
            else:
                # Because of the while loop, this will just print the error and restart the menu!
                print("[-] Error: File not found. Please check the spelling and try again.")
                
        elif choice == '2':
            target_vault = input("Enter the name of the vault file to open: ")
            if os.path.exists(target_vault):
                user_password = getpass.getpass("Enter the master password to unlock: ")
                print(f"[*] Attempting to decrypt {target_vault}...")
                decrypt_file(target_vault, user_password)
            else:
                print("[-] Error: Vault file not found. Please check the spelling and try again.")
                
        elif choice == '3':
            # This 'break' command destroys the while loop and closes the script
            print("[*] Exiting Crypto Vault. Stay secure!")
            break
            
        else:
            print("[-] Invalid choice. Please select 1, 2, or 3.")