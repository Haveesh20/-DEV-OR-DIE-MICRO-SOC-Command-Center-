import logging
from datetime import datetime, timezone

from celery import shared_task

from apps.detection.engine import evaluate_log_for_incidents
from apps.ingestion.geoip import resolve_geo
from apps.ingestion.mongo import get_attack_logs_collection

logger = logging.getLogger(__name__)


def _serialize_log_for_ws(doc: dict, mongo_id: str) -> dict:
    ts = doc.get("timestamp")
    ts_str = ts.isoformat() if isinstance(ts, datetime) else str(ts)
    return {
        "id": mongo_id,
        "event_id": doc.get("event_id"),
        "timestamp": ts_str,
        "source_ip": doc.get("source_ip"),
        "target_endpoint": doc.get("target_endpoint"),
        "target_port": doc.get("target_port"),
        "attack_type": doc.get("attack_type"),
        "severity": doc.get("severity"),
        "payload_snippet": doc.get("payload_snippet"),
        "http_method": doc.get("http_method"),
        "status_code": doc.get("status_code"),
        "geo": doc.get("geo"),
        "classified": doc.get("classified", False),
        "incident_id": doc.get("incident_id"),
    }


def process_single_log_sync(event: dict, collection=None, redis_client=None) -> dict:
    """Enrich GeoIP, persist to MongoDB, evaluate detection rules, and broadcast via WS."""
    col = collection if collection is not None else get_attack_logs_collection()

    raw_ts = event.get("timestamp")
    if isinstance(raw_ts, str):
        parsed_ts = datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
    elif isinstance(raw_ts, datetime):
        parsed_ts = raw_ts
    else:
        parsed_ts = datetime.now(timezone.utc)

    if parsed_ts.tzinfo is None:
        parsed_ts = parsed_ts.replace(tzinfo=timezone.utc)

    doc = {
        "event_id": str(event.get("event_id", "")),
        "timestamp": parsed_ts,
        "source_ip": event["source_ip"],
        "target_endpoint": event["target_endpoint"],
        "target_port": int(event.get("target_port", 443)),
        "attack_type": event["attack_type"],
        "severity": event.get("severity", "MEDIUM"),
        "payload_snippet": event.get("payload_snippet", ""),
        "http_method": event.get("http_method", "GET"),
        "status_code": int(event.get("status_code", 400)),
        "geo": resolve_geo(event["source_ip"], event.get("geo")),
        "classified": False,
        "incident_id": None,
    }

    result = col.insert_one(doc)
    mongo_id = str(result.inserted_id)

    incident = evaluate_log_for_incidents(doc, mongo_id, redis_client=redis_client)
    if incident is not None:
        doc["classified"] = True
        doc["incident_id"] = str(incident.id)
        try:
            col.update_one(
                {"_id": result.inserted_id},
                {"$set": {"classified": True, "incident_id": str(incident.id)}},
            )
        except Exception as exc:
            logger.warning("Failed to update Mongo log incident reference: %s", exc)

    ws_payload = _serialize_log_for_ws(doc, mongo_id)
    try:
        from apps.realtime.broadcaster import broadcast_event

        broadcast_event("log.new", ws_payload)
    except Exception as exc:
        logger.debug("WebSocket broadcast skipped: %s", exc)

    return ws_payload


@shared_task(name="apps.ingestion.tasks.process_attack_logs_batch")
def process_attack_logs_batch(events: list[dict]) -> int:
    processed = 0
    for event in events:
        try:
            process_single_log_sync(event)
            processed += 1
        except Exception as exc:
            logger.exception("Error processing attack log event: %s", exc)
    return processed
