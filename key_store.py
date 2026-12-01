
from pathlib import Path

from crypto_module import generate_key


KEY_FILE = Path("secret.key")


def get_shared_key():

    if KEY_FILE.exists():

        return KEY_FILE.read_bytes()

    key = generate_key()

    KEY_FILE.write_bytes(key)

    print("[KEY STORE] New shared key generated")

    return key
