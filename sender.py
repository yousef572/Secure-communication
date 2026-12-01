
import base64

from crypto_module import encrypt_message


def create_packet(message, key, sequence_number):

    # Encrypt the original message
    nonce, encrypted_data = encrypt_message(
        message,
        key,
        sequence_number
    )

    # Prepare packet for transmission
    packet = {
        "sequence": sequence_number,
        "nonce": base64.b64encode(nonce).decode("utf-8"),
        "ciphertext": base64.b64encode(encrypted_data).decode("utf-8")
    }

    return packet
if __name__ == "__main__":

    from crypto_module import generate_key

    key = generate_key()

    packet = create_packet(
        "Hello from SecureLink!",
        key,
        1
    )

    print("SENDER CREATED PACKET")
    print("---------------------")

    for field, value in packet.items():
        print(field, ":", value)