import random
import uuid
from datetime import datetime, timezone

SQLI_PAYLOADS = [
    "' OR '1'='1' --",
    "1; DROP TABLE users; --",
    "' UNION SELECT username, password_hash FROM accounts_user --",
    "admin' AND SLEEP(5) --",
    "1' OR 1=1 LIMIT 1 /*",
]

SQLI_ENDPOINTS = [
    "/api/v1/products?category=",
    "/api/v1/orders/lookup",
    "/api/v1/auth/login",
    "/api/v1/reports/export",
]


def generate_sqli_event(source_ip: str, geo: dict | None = None) -> dict:
    payload = random.choice(SQLI_PAYLOADS)
    endpoint = random.choice(SQLI_ENDPOINTS)
    severity = "CRITICAL" if ("UNION" in payload or "DROP" in payload) else "HIGH"

    event = {
        "event_id": str(uuid.uuid4()),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source_ip": source_ip,
        "target_endpoint": endpoint,
        "target_port": 443,
        "attack_type": "SQLI",
        "severity": severity,
        "payload_snippet": payload,
        "http_method": "POST" if "login" in endpoint or "lookup" in endpoint else "GET",
        "status_code": 400,
    }
    if geo:
        event["geo"] = geo
    return event
