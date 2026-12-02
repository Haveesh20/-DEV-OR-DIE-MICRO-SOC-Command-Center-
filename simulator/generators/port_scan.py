import random
import uuid
from datetime import datetime, timezone

COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 1433, 3306, 3389, 5432, 6379, 8000, 8080, 9200, 27017]


def generate_port_scan_event(
    source_ip: str,
    geo: dict | None = None,
    target_port: int | None = None,
) -> dict:
    port = target_port if target_port is not None else random.choice(COMMON_PORTS)
    severity = "MEDIUM" if port in (22, 3389, 5432, 6379, 27017) else "LOW"

    event = {
        "event_id": str(uuid.uuid4()),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source_ip": source_ip,
        "target_endpoint": f"tcp://{port}",
        "target_port": port,
        "attack_type": "PORT_SCAN",
        "severity": severity,
        "payload_snippet": f"SYN probe detected on TCP port {port}",
        "http_method": "TCP",
        "status_code": 0,
    }
    if geo:
        event["geo"] = geo
    return event
