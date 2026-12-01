
import socket
import json
import struct

from key_store import get_shared_key
from sender import create_packet


RELAY_HOST = "10.79.136.162"
RELAY_PORT = 6001

sequence_number = 0


def send_packet(packet):

    packet_data = json.dumps(packet).encode("utf-8")

    message_size = len(packet_data)

    header = struct.pack("!I", message_size)

    client = socket.socket(
        socket.AF_INET,
        socket.SOCK_STREAM
    )

    with client:

        client.connect((RELAY_HOST, RELAY_PORT))

        client.sendall(header + packet_data)

        print("[SENDER] Packet sent successfully")


if __name__ == "__main__":

    key = get_shared_key()

    print("\n========== SECURELINK SENDER ==========")

    while True:

        message = input("\nEnter message (or exit): ")

        if message.lower() == "exit":
            break

        sequence_number += 1

        packet = create_packet(
            message,
            key,
            sequence_number
        )

        send_packet(packet)

        print("[SENDER] Sequence:", sequence_number)
