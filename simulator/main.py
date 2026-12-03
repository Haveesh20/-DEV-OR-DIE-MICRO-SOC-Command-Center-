import argparse
import json
import logging
import os
import random
import time
from pathlib import Path

import requests
from dotenv import load_dotenv

from generators import (
    generate_brute_force_event,
    generate_port_scan_event,
    generate_sqli_event,
    generate_xss_event,
)

load_dotenv()

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [SIMULATOR] %(levelname)s %(message)s",
)
logger = logging.getLogger("soc-simulator")

BASE_DIR = Path(__file__).resolve().parent
GEO_POOL_PATH = BASE_DIR / "data" / "ip_geo_pool.json"

BACKEND_URL = os.getenv("BACKEND_URL", "http://localhost:8000").rstrip("/")
SIMULATOR_API_KEY = os.getenv("SIMULATOR_API_KEY", "dev-simulator-key-change-me")
DEFAULT_MODE = os.getenv("SIMULATOR_MODE", "normal")

SYSTEM_OWNERS = [
    ("sys-user1", "user1"),
    ("sys-user2", "user2"),
]


def load_geo_pool() -> list[dict]:
    with GEO_POOL_PATH.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def pick_attacker(pool: list[dict]) -> tuple[str, dict]:
    entry = random.choice(pool)
    geo = {
        "country": entry["country"],
        "country_code": entry["country_code"],
        "city": entry["city"],
        "lat": entry["lat"],
        "lng": entry["lng"],
    }
    return entry["ip"], geo


def build_event(
    attack_type: str,
    ip: str,
    geo: dict,
    port: int | None = None,
    system_owner: tuple[str, str] | None = None,
) -> dict:
    if attack_type == "XSS":
        event = generate_xss_event(ip, geo)
    elif attack_type == "SQLI":
        event = generate_sqli_event(ip, geo)
    elif attack_type == "PORT_SCAN":
        event = generate_port_scan_event(ip, geo, target_port=port)
    else:
        event = generate_brute_force_event(ip, geo)

    sys_id, owner_username = system_owner or random.choice(SYSTEM_OWNERS)
    event["system_id"] = sys_id
    event["owner_username"] = owner_username
    return event


def fetch_remote_mode(session: requests.Session, headers: dict) -> tuple[str, str | None]:
    """Query backend for the current simulator mode; fall back gracefully if unavailable."""
    try:
        resp = session.get(
            f"{BACKEND_URL}/api/v1/logs/simulator-state",
            headers=headers,
            timeout=3,
        )
        if resp.ok:
            data = resp.json()
            return data.get("mode", DEFAULT_MODE), data.get("attack_type")
    except requests.RequestException:
        pass
    return DEFAULT_MODE, None


def post_events(session: requests.Session, headers: dict, events: list[dict]) -> None:
    if not events:
        return
    try:
        resp = session.post(
            f"{BACKEND_URL}/api/v1/logs/ingest",
            headers=headers,
            json={"events": events},
            timeout=5,
        )
        if resp.status_code not in (200, 202):
            logger.warning("Ingest returned %s: %s", resp.status_code, resp.text[:200])
        else:
            logger.info("Sent %d attack log(s) -> %s", len(events), resp.status_code)
    except requests.RequestException as exc:
        logger.warning("Failed to reach backend ingest endpoint: %s", exc)


def generate_normal_batch(pool: list[dict]) -> list[dict]:
    ip, geo = pick_attacker(pool)
    attack_type = random.choices(
        ["BRUTE_FORCE", "XSS", "SQLI", "PORT_SCAN"],
        weights=[0.35, 0.25, 0.2, 0.2],
        k=1,
    )[0]
    return [build_event(attack_type, ip, geo)]


def generate_spike_batch(pool: list[dict]) -> list[dict]:
    events: list[dict] = []
    # Coordinated brute-force burst from a single attacker
    bf_ip, bf_geo = pick_attacker(pool)
    bf_owner = random.choice(SYSTEM_OWNERS)
    for _ in range(6):
        events.append(build_event("BRUTE_FORCE", bf_ip, bf_geo, system_owner=bf_owner))

    # Coordinated SQLi burst
    sqli_ip, sqli_geo = pick_attacker(pool)
    sqli_owner = random.choice(SYSTEM_OWNERS)
    for _ in range(3):
        events.append(build_event("SQLI", sqli_ip, sqli_geo, system_owner=sqli_owner))

    # Rapid port scan sweep across distinct ports
    ps_ip, ps_geo = pick_attacker(pool)
    ps_owner = random.choice(SYSTEM_OWNERS)
    for port in random.sample(range(20, 1024), 11):
        events.append(build_event("PORT_SCAN", ps_ip, ps_geo, port=port, system_owner=ps_owner))

    # Additional XSS probes
    xss_ip, xss_geo = pick_attacker(pool)
    xss_owner = random.choice(SYSTEM_OWNERS)
    for _ in range(4):
        events.append(build_event("XSS", xss_ip, xss_geo, system_owner=xss_owner))

    return events


def generate_custom_batch(pool: list[dict], attack_type: str | None) -> list[dict]:
    chosen = attack_type or "BRUTE_FORCE"
    ip, geo = pick_attacker(pool)
    owner = random.choice(SYSTEM_OWNERS)
    if chosen == "PORT_SCAN":
        return [
            build_event("PORT_SCAN", ip, geo, port=p, system_owner=owner)
            for p in random.sample(range(20, 1024), 12)
        ]
    count = 6 if chosen == "BRUTE_FORCE" else 4
    return [build_event(chosen, ip, geo, system_owner=owner) for _ in range(count)]


def run_loop(fixed_mode: str | None = None, once: bool = False) -> None:
    pool = load_geo_pool()
    session = requests.Session()
    headers = {"X-Simulator-Key": SIMULATOR_API_KEY, "Content-Type": "application/json"}

    logger.info("SOC Sentinel Attack Simulator starting (backend=%s)", BACKEND_URL)

    while True:
        if fixed_mode:
            mode, custom_type = fixed_mode, None
        else:
            mode, custom_type = fetch_remote_mode(session, headers)

        if mode == "idle":
            logger.debug("Simulator in idle mode; sleeping...")
            if once:
                break
            time.sleep(2.5)
            continue

        if mode == "spike":
            events = generate_spike_batch(pool)
            post_events(session, headers, events)
            sleep_for = 1.0
        elif mode == "custom_attack":
            events = generate_custom_batch(pool, custom_type)
            post_events(session, headers, events)
            sleep_for = 1.5
        else:
            events = generate_normal_batch(pool)
            post_events(session, headers, events)
            sleep_for = random.uniform(1.5, 2.8)

        if once:
            break
        time.sleep(sleep_for)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="SOC Sentinel Attack Log Simulator")
    parser.add_argument(
        "--mode",
        choices=["idle", "normal", "spike", "custom_attack"],
        default=None,
        help="Override backend simulator mode",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Emit a single batch and exit",
    )
    args = parser.parse_args()
    run_loop(fixed_mode=args.mode, once=args.once)
