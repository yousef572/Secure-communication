
import socket
import struct
import json
import base64


HOST = "0.0.0.0"
RELAY_PORT = 6001

RECEIVER_HOST = "10.79.136.155"
RECEIVER_PORT = 6002

previous_packet = None


def receive_exact(connection, size):

    data = b""

    while len(data) < size:

        chunk = connection.recv(size - len(data))

        if not chunk:
            return None

        data += chunk

    return data


def forward_to_receiver(packet_data):

    receiver_socket = socket.socket(
        socket.AF_INET,
        socket.SOCK_STREAM
    )

    with receiver_socket:

        receiver_socket.connect(
            (RECEIVER_HOST, RECEIVER_PORT)
        )

        header = struct.pack("!I", len(packet_data))

        receiver_socket.sendall(header + packet_data)


def tamper_packet(packet_data):

    packet = json.loads(packet_data.decode("utf-8"))

    encrypted_data = bytearray(
        base64.b64decode(
            packet["ciphertext"],
            validate=True
        )
    )

    encrypted_data[0] ^= 1

    packet["ciphertext"] = base64.b64encode(
        bytes(encrypted_data)
    ).decode("utf-8")

    return json.dumps(packet).encode("utf-8")


def process_packet(packet_data):

    global previous_packet

    print("\n[RELAY] Packet received")

    print("\nChoose Relay Mode:")
    print("1 - Normal")
    print("2 - Tampering Attack")
    print("3 - Replay Attack")

    choice = input("Your choice: ").strip()

    if choice == "1":

        print("[RELAY] Normal Mode")

        forward_to_receiver(packet_data)

        previous_packet = packet_data

    elif choice == "2":

        print("[RELAY] Tampering Attack")

        modified_packet = tamper_packet(packet_data)

        forward_to_receiver(modified_packet)

       # previous_packet = packet_data

    elif choice == "3":

        print("[RELAY] Replay Attack")

        if previous_packet is None:

            print("[RELAY] No previous packet available")
            print("[RELAY] Forwarding current packet normally")

            forward_to_receiver(packet_data)

            previous_packet = packet_data

        else:

            print("[RELAY] Resending old packet")

            forward_to_receiver(previous_packet)

    else:

        print("[RELAY] Invalid choice")
        print("[RELAY] Packet dropped")


relay_server = socket.socket(
    socket.AF_INET,
    socket.SOCK_STREAM
)

relay_server.setsockopt(
    socket.SOL_SOCKET,
    socket.SO_REUSEADDR,
    1
)

relay_server.bind((HOST, RELAY_PORT))
relay_server.listen(5)

print("[RELAY] Waiting for Sender...")


while True:

    connection, address = relay_server.accept()

    with connection:

        print("\n[RELAY] Sender connected:", address)

        while True:

            header = receive_exact(connection, 4)

            if header is None:
                break

            message_size = struct.unpack("!I", header)[0]

            if message_size == 0 or message_size > 65536:
                print("[RELAY] Invalid packet size")
                break

            packet_data = receive_exact(
                connection,
                message_size
            )

            if packet_data is None:
                break

            try:

                process_packet(packet_data)

            except (ValueError, KeyError, TypeError):
                print("[RELAY] Invalid packet format")

            except OSError as error:
                print("[RELAY] Network error:", error)
