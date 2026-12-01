
from crypto_module import generate_key
from sender import create_packet
from relay import forward_packet


key = generate_key()


print("\n========== SECURELINK ==========\n")


# TEST 1: Normal Communication

print("\n[TEST 1] NORMAL COMMUNICATION")

packet1 = create_packet(
    "Hello from SecureLink!",
    key,
    1
)

forward_packet(packet1, key, "normal")


# TEST 2: Replay Attack

print("\n[TEST 2] REPLAY ATTACK")

forward_packet(packet1, key, "replay")


# TEST 3: Tampering Attack

print("\n[TEST 3] TAMPERING ATTACK")

packet2 = create_packet(
    "This message is protected",
    key,
    2
)

forward_packet(packet2, key, "tamper")


# TEST 4: Normal Communication Again

print("\n[TEST 4] NORMAL COMMUNICATION AGAIN")

packet3 = create_packet(
    "SecureLink is working!",
    key,
    2
)

forward_packet(packet3, key, "normal")
