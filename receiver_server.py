
import socket
import json
import struct

from key_store import get_shared_key
from Reciver import receive_packet


HOST = "127.0.0.1"
PORT = 6002

key = get_shared_key()

server = socket.socket(
    socket.AF_INET,
    socket.SOCK_STREAM
)

server.setsockopt(
    socket.SOL_SOCKET,
    socket.SO_REUSEADDR,
    1
)

server.bind((HOST, PORT))
server.listen(5)


def receive_exact(connection, size):

    data = b""

    while len(data) < size:

        chunk = connection.recv(size - len(data))

        if not chunk:
            return None

        data += chunk

    return data


print("[RECEIVER] Waiting for connection...")


while True:

    connection, address = server.accept()

    with connection:

        print("[RECEIVER] Connected:", address)

        while True:

            header = receive_exact(connection, 4)

            if header is None:
                break

            message_size = struct.unpack("!I", header)[0]

            if message_size == 0 or message_size > 65536:
                print("[RECEIVER] Invalid packet size")
                break

            data = receive_exact(connection, message_size)

            if data is None:
                break

            try:
                packet = json.loads(data.decode("utf-8"))

                receive_packet(packet, key)

            except (ValueError, KeyError, TypeError):
                print("[RECEIVER] Invalid packet format")
