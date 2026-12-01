
import base64

from Reciver import receive_packet


def forward_packet(packet, key, mode="normal"):

    print("\n[RELAY] Packet received from Sender")

    if mode == "normal":

        print("[RELAY] Normal Mode")
        print("[RELAY] Forwarding packet...")

        receive_packet(packet, key)

    elif mode == "tamper":

        print("[RELAY] Attack Mode: TAMPERING")

        modified_packet = packet.copy()

        encrypted_data = bytearray(
            base64.b64decode(
                modified_packet["ciphertext"]
            )
        )

        encrypted_data[0] ^= 1

        modified_packet["ciphertext"] = base64.b64encode(
            bytes(encrypted_data)
        ).decode("utf-8")

        print("[RELAY] Ciphertext Modified!")

        receive_packet(modified_packet, key)

    elif mode == "replay":

        print("[RELAY] Attack Mode: REPLAY")
        print("[RELAY] Resending Old Packet...")

        receive_packet(packet, key)

    print("[RELAY] Operation Completed")
