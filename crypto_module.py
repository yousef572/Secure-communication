
import secrets
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def generate_key():
    return AESGCM.generate_key(bit_length=256)


def encrypt_message(message, key, sequence_number):
    aes = AESGCM(key)

    # Generate a unique 96-bit nonce
    nonce = secrets.token_bytes(12)

    # Convert sequence number into authenticated data
    aad = sequence_number.to_bytes(8, byteorder="big")

    message_bytes = message.encode("utf-8")

    encrypted_data = aes.encrypt(
        nonce,
        message_bytes,
        aad
    )

    return nonce, encrypted_data


def decrypt_message(nonce, encrypted_data, key, sequence_number):
    aes = AESGCM(key)

    aad = sequence_number.to_bytes(8, byteorder="big")

    decrypted_bytes = aes.decrypt(
        nonce,
        encrypted_data,
        aad
    )

    return decrypted_bytes.decode("utf-8")
