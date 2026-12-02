import random
import uuid
from datetime import datetime, timezone

TARGET_USERNAMES = ["admin", "root", "analyst1", "ops_lead", "svc_deploy", "finance_admin"]


def generate_brute_force_event(source_ip: str, geo: dict | None = None) -> dict:
    username = random.choice(TARGET_USERNAMES)
    event = {
        "event_id": str(uuid.uuid4()),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source_ip": source_ip,
        "target_endpoint": "/api/v1/auth/login",
        "target_port": 443,
        "attack_type": "BRUTE_FORCE",
        "severity": "MEDIUM",
        "payload_snippet": f"Failed login attempt for user '{username}' (invalid credentials)",
        "http_method": "POST",
        "status_code": 401,
    }
    if geo:
        event["geo"] = geo
    return event
