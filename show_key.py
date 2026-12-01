from key_store import get_shared_key

key = get_shared_key()

print("Shared Key (HEX):")
print(key.hex())

print("Key Length:", len(key), "bytes")