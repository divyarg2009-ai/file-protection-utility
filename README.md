import os
import hashlib
import hmac
import secrets


def derive_keys(password: str, salt: bytes) -> tuple[bytes, bytes]:
    """Derive separate 32-byte encryption and authentication keys using PBKDF2."""
    key_material = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        200_000,
        dklen=64,
    )
    return key_material[:32], key_material[32:]


def xor_stream(data: bytes, enc_key: bytes, nonce: bytes) -> bytes:
    """Encrypt or decrypt bytes using a SHA-256 counter keystream."""
    output = bytearray()
    block_count = (len(data) + 31) // 32

    for counter in range(block_count):
        counter_bytes = counter.to_bytes(8, "big")
        keystream_block = hashlib.sha256(enc_key + nonce + counter_bytes).digest()
        chunk = data[counter * 32 : (counter + 1) * 32]
        for b, k in zip(chunk, keystream_block):
            output.append(b ^ k)

    return bytes(output)


def protect_file(file_path: str, password: str) -> str:
    """Convert a file into an encrypted, tamper-evident '.locked' file."""
    if not os.path.isfile(file_path):
        raise FileNotFoundError(f"File not found: '{file_path}'")

    with open(file_path, "rb") as f:
        plaintext = f.read()

    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(16)
    enc_key, mac_key = derive_keys(password, salt)

    ciphertext = xor_stream(plaintext, enc_key, nonce)
    tag = hmac.new(mac_key, salt + nonce + ciphertext, hashlib.sha256).digest()

    protected_path = f"{file_path}.locked"
    with open(protected_path, "wb") as f:
        # Layout: 16B salt + 16B nonce + 32B HMAC tag + ciphertext
        f.write(salt + nonce + tag + ciphertext)

    return protected_path


def restore_file(protected_path: str, password: str) -> str:
    """Verify password and restore a '.locked' file back to its original state."""
    if not os.path.isfile(protected_path):
        raise FileNotFoundError(f"Protected file not found: '{protected_path}'")

    with open(protected_path, "rb") as f:
        blob = f.read()

    if len(blob) < 64:
        raise ValueError("Invalid or corrupted '.locked' file.")

    salt = blob[:16]
    nonce = blob[16:32]
    stored_tag = blob[32:64]
    ciphertext = blob[64:]

    enc_key, mac_key = derive_keys(password, salt)
    expected_tag = hmac.new(mac_key, salt + nonce + ciphertext, hashlib.sha256).digest()

    if not hmac.compare_digest(stored_tag, expected_tag):
        raise PermissionError("Access denied: Incorrect password or corrupted file.")

    plaintext = xor_stream(ciphertext, enc_key, nonce)

    if protected_path.endswith(".locked"):
        restored_path = protected_path[:-7]
    else:
        restored_path = f"{protected_path}.restored"

    with open(restored_path, "wb") as f:
        f.write(plaintext)

    return restored_path


def main():
    print("=== File Protection Utility ===")
    print("1. Protect a File")
    print("2. Restore a File")
    choice = input("Enter choice (1 or 2): ").strip()

    if choice == "1":
        file_path = input("Enter file path to protect: ").strip().strip('"')
        password = input("Set protection password: ").strip()

        if not password:
            print("Error: Password cannot be empty.")
            return

        try:
            output_file = protect_file(file_path, password)
            print(f"Success! Protected file created: {output_file}")
        except Exception as e:
            print(f"Error: {e}")

    elif choice == "2":
        protected_path = input("Enter '.locked' file path to restore: ").strip().strip('"')
        password = input("Enter protection password: ").strip()

        try:
            restored_file = restore_file(protected_path, password)
            print(f"Success! File restored to: {restored_file}")
        except Exception as e:
            print(f"Error: {e}")

    else:
        print("Invalid choice. Please enter 1 or 2.")


if __name__ == "__main__":
    main()
