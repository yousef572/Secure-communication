
import json
from datetime import datetime, timezone


LOG_FILE = "securelink_logs.jsonl"


def log_event(event_type, status, details=""):

    event = {
        "timestamp": datetime.now(timezone.utc).astimezone().isoformat(),
        "event": event_type,
        "status": status,
        "details": details
    }

    with open(LOG_FILE, "a", encoding="utf-8") as file:

        file.write(json.dumps(event) + "\n")
