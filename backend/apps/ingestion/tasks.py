import logging
from datetime import UTC, datetime, timedelta

from celery import shared_task
from django.contrib.auth import get_user_model

from apps.detection.engine import evaluate_log_for_incidents
from apps.ingestion.geoip import resolve_geo
from apps.ingestion.models import AttackLogRecord
from apps.ingestion.mongo import get_attack_logs_collection

logger = logging.getLogger(__name__)
User = get_user_model()


def _resolve_log_owner(event: dict):
    """Resolve the User and system_id from whom the log was captured."""
    raw_system_id = (event.get("system_id") or event.get("target_host") or "").strip()
    raw_owner = (event.get("owner_username") or "").strip()

    owner = None
    if raw_owner:
        owner = User.objects.filter(username__iexact=raw_owner).first()
    if owner is None and raw_system_id:
        owner = User.objects.filter(system_id__iexact=raw_system_id).first()

    resolved_system_id = raw_system_id or (owner.system_id if owner else "")
    resolved_username = owner.username if owner else raw_owner
    resolved_user_id = str(owner.id) if owner else None
    return owner, resolved_system_id, resolved_username, resolved_user_id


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
        "system_id": doc.get("system_id", ""),
        "owner_username": doc.get("owner_username", ""),
        "owner_user_id": doc.get("owner_user_id"),
        "classified": doc.get("classified", False),
        "incident_id": doc.get("incident_id"),
    }


def _backfill_incident_logs(
    incident,
    doc: dict,
    parsed_ts: datetime,
    used_sql_fallback: bool,
    col=None,
) -> None:
    """Link earlier unclassified logs in the detection window to the escalated incident."""
    window_secs = incident.rule.window_seconds if incident.rule else 120
    since_ts = parsed_ts - timedelta(seconds=window_secs)
    inc_id = str(incident.id)
    samples = list(incident.sample_log_ids or [])

    if used_sql_fallback:
        qs = AttackLogRecord.objects.filter(
            source_ip=doc["source_ip"],
            classified=False,
            timestamp__gte=since_ts,
        )
        if doc.get("system_id"):
            qs = qs.filter(system_id=doc["system_id"])
        if incident.rule and incident.rule.attack_type != "ANY":
            qs = qs.filter(attack_type=doc["attack_type"])
        for rec_id in qs.values_list("id", flat=True):
            sid = str(rec_id)
            if sid not in samples:
                samples.append(sid)
        qs.update(classified=True, incident_id=inc_id)
    elif col is not None:
        query: dict = {
            "source_ip": doc["source_ip"],
            "classified": False,
            "timestamp": {"$gte": since_ts},
        }
        if doc.get("system_id"):
            query["system_id"] = doc["system_id"]
        if incident.rule and incident.rule.attack_type != "ANY":
            query["attack_type"] = doc["attack_type"]
        try:
            matching_ids = [d["_id"] for d in col.find(query, {"_id": 1})]
            if matching_ids:
                col.update_many(
                    {"_id": {"$in": matching_ids}},
                    {"$set": {"classified": True, "incident_id": inc_id}},
                )
                for mid in matching_ids:
                    sid = str(mid)
                    if sid not in samples:
                        samples.append(sid)
        except Exception as exc:
            logger.debug("Mongo backfill skipped: %s", exc)

    if len(samples) != len(incident.sample_log_ids or []):
        incident.sample_log_ids = samples[-25:]
        incident.save(update_fields=["sample_log_ids"])


def process_single_log_sync(event: dict, collection=None, redis_client=None) -> dict:
    """Enrich GeoIP, persist to MongoDB (or SQL fallback), evaluate rules, and broadcast via WS."""
    raw_ts = event.get("timestamp")
    if isinstance(raw_ts, str):
        parsed_ts = datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
    elif isinstance(raw_ts, datetime):
        parsed_ts = raw_ts
    else:
        parsed_ts = datetime.now(UTC)

    if parsed_ts.tzinfo is None:
        parsed_ts = parsed_ts.replace(tzinfo=UTC)

    owner, system_id, owner_username, owner_user_id = _resolve_log_owner(event)
    geo = resolve_geo(event["source_ip"], event.get("geo"))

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
        "geo": geo,
        "system_id": system_id,
        "owner_username": owner_username,
        "owner_user_id": owner_user_id,
        "classified": False,
        "incident_id": None,
    }

    mongo_id = None
    inserted_id = None
    col = None
    used_sql_fallback = False

    try:
        col = collection if collection is not None else get_attack_logs_collection()
        result = col.insert_one(doc)
        inserted_id = result.inserted_id
        mongo_id = str(inserted_id)
    except Exception as exc:
        logger.debug("MongoDB unavailable (%s); storing log in SQL fallback.", exc)
        used_sql_fallback = True
        sql_rec = AttackLogRecord.objects.create(
            event_id=doc["event_id"],
            timestamp=parsed_ts,
            source_ip=doc["source_ip"],
            target_endpoint=doc["target_endpoint"],
            target_port=doc["target_port"],
            attack_type=doc["attack_type"],
            severity=doc["severity"],
            payload_snippet=doc["payload_snippet"],
            http_method=doc["http_method"],
            status_code=doc["status_code"],
            geo=geo,
            system_id=system_id,
            owner_username=owner_username,
            owner_user=owner,
        )
        mongo_id = str(sql_rec.id)

    incident = evaluate_log_for_incidents(doc, mongo_id, redis_client=redis_client)
    if incident is not None:
        doc["classified"] = True
        doc["incident_id"] = str(incident.id)
        if not used_sql_fallback and col is not None and inserted_id is not None:
            try:
                col.update_one(
                    {"_id": inserted_id},
                    {"$set": {"classified": True, "incident_id": str(incident.id)}},
                )
            except Exception as exc:
                logger.warning("Failed to update Mongo log incident reference: %s", exc)
        elif used_sql_fallback:
            AttackLogRecord.objects.filter(id=mongo_id).update(
                classified=True, incident_id=str(incident.id)
            )
        _backfill_incident_logs(incident, doc, parsed_ts, used_sql_fallback, col=col)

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
