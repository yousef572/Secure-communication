
import base64
import binascii

from cryptography.exceptions import InvalidTag

from crypto_module import decrypt_message
from event_logger import log_event


last_sequence = 0


def receive_packet(packet, key):

    global last_sequence

    try:

        sequence_number = packet["sequence"]

        if not isinstance(sequence_number, int) or sequence_number < 1:
            raise ValueError("Invalid sequence number")

        if sequence_number <= last_sequence:

            print("ALERT: Replay Attack Detected!")
            print("Message Rejected!")

            log_event(
                "replay_detected",
                "rejected",
                f"Sequence: {sequence_number}"
            )

            return False

        nonce = base64.b64decode(
            packet["nonce"],
            validate=True
        )

        encrypted_data = base64.b64decode(
            packet["ciphertext"],
            validate=True
        )

        message = decrypt_message(
            nonce,
            encrypted_data,
            key,
            sequence_number
        )

        last_sequence = sequence_number

        print("MESSAGE ACCEPTED!")
        print("Received Message:", message)

        log_event(
            "message_received",
            "accepted",
            f"Sequence: {sequence_number}"
        )

        return True

    except InvalidTag:

        print("ALERT: Message Authentication Failed!")
        print("Message Rejected!")

        log_event(
            "tampering_detected",
            "rejected",
            "AES-GCM authentication failed"
        )

        return False

    except (ValueError, KeyError, TypeError, binascii.Error, OverflowError):

        print("[RECEIVER] Invalid packet")

        log_event(
            "invalid_packet",
            "rejected",
            "Malformed packet or invalid data"
        )

        return False
