import logging
import threading
import time
from datetime import datetime, timezone

from django.contrib.auth import get_user_model

from apps.detection.choices import AttackType
from apps.detection.models import DetectionRule
from apps.incidents.models import Incident, IncidentAuditLog
from apps.ingestion.redis_client import get_redis, mark_redis_unavailable
from apps.remediation.models import RemediationPlaybook

logger = logging.getLogger(__name__)
User = get_user_model()

_FALLBACK_LOCK = threading.Lock()
_FALLBACK_ZSETS: dict[str, dict[str, float]] = {}
_FALLBACK_COOLDOWNS: dict[str, tuple[str, float]] = {}


def _fallback_sliding_count(key: str, member: str, now_ts: float, cutoff: float) -> int:
    with _FALLBACK_LOCK:
        bucket = _FALLBACK_ZSETS.setdefault(key, {})
        bucket[member] = now_ts
        expired = [m for m, ts in bucket.items() if ts <= cutoff]
        for m in expired:
            del bucket[m]
        return len(bucket)


def _fallback_get_cooldown(key: str, now_ts: float) -> str | None:
    with _FALLBACK_LOCK:
        entry = _FALLBACK_COOLDOWNS.get(key)
        if not entry:
            return None
        val, expires_at = entry
        if now_ts >= expires_at:
            del _FALLBACK_COOLDOWNS[key]
            return None
        return val


def _fallback_set_cooldown(key: str, val: str, ttl_seconds: int, now_ts: float) -> None:
    with _FALLBACK_LOCK:
        _FALLBACK_COOLDOWNS[key] = (val, now_ts + max(1, ttl_seconds))


def _serialize_incident_event(incident: Incident) -> dict:
    return {
        "id": str(incident.id),
        "title": incident.title,
        "attack_type": incident.attack_type,
        "severity": incident.severity,
        "status": incident.status,
        "source_ip": incident.source_ip,
        "system_id": incident.system_id,
        "affected_user_id": str(incident.affected_user_id) if incident.affected_user_id else None,
        "event_count": incident.event_count,
        "detected_at": incident.detected_at.isoformat() if incident.detected_at else None,
        "assigned_to_id": str(incident.assigned_to_id) if incident.assigned_to_id else None,
    }


def _broadcast_incident(event_name: str, incident: Incident) -> None:
    try:
        from apps.realtime.broadcaster import broadcast_event

        broadcast_event(event_name, _serialize_incident_event(incident))
    except Exception as exc:
        logger.debug("WebSocket broadcast skipped: %s", exc)


def evaluate_log_for_incidents(log_doc: dict, log_id: str, redis_client=None) -> Incident | None:
    """
    Evaluate an enriched attack log against enabled DetectionRules using Redis
    sliding-window counters and cooldown deduplication.
    """
    r = redis_client or get_redis()
    attack_type = log_doc.get("attack_type", "")
    source_ip = log_doc.get("source_ip", "0.0.0.0")
    system_id = (log_doc.get("system_id") or "").strip()
    owner_user_id = log_doc.get("owner_user_id")
    owner_username = (log_doc.get("owner_username") or "").strip()
    event_id = log_doc.get("event_id", log_id)
    now_ts = time.time()

    affected_user = None
    if owner_user_id:
        affected_user = User.objects.filter(id=owner_user_id).first()
    elif owner_username:
        affected_user = User.objects.filter(username__iexact=owner_username).first()
    elif system_id:
        affected_user = User.objects.filter(system_id__iexact=system_id).first()

    # Record per-minute rate bucket for anomaly spike detection
    minute_key = f"rate:minute:{datetime.now(timezone.utc).strftime('%Y%m%d%H%M')}"
    try:
        pipe = r.pipeline()
        pipe.incr(minute_key)
        pipe.expire(minute_key, 7200)
        pipe.execute()
    except Exception as exc:
        if redis_client is None:
            mark_redis_unavailable()
        logger.debug("Redis rate counter update skipped: %s", exc)

    rules = list(
        DetectionRule.objects.filter(
            is_enabled=True,
            attack_type__in=[attack_type, AttackType.ANY],
        )
    )
    if not rules:
        return None

    matched_incident: Incident | None = None

    for rule in rules:
        window = max(1, rule.window_seconds)
        cutoff = now_ts - window

        scope = f"{source_ip}:{system_id}" if system_id else source_ip
        try:
            if rule.attack_type == AttackType.PORT_SCAN:
                port = str(log_doc.get("target_port") or 0)
                key = f"ports:{scope}"
                pipe = r.pipeline()
                pipe.zadd(key, {port: now_ts})
                pipe.zremrangebyscore(key, "-inf", cutoff)
                pipe.zcard(key)
                pipe.expire(key, window + 10)
                _, _, current_count, _ = pipe.execute()
            else:
                key = f"win:{rule.attack_type}:{scope}"
                member = f"{now_ts}:{event_id}"
                pipe = r.pipeline()
                pipe.zadd(key, {member: now_ts})
                pipe.zremrangebyscore(key, "-inf", cutoff)
                pipe.zcard(key)
                pipe.expire(key, window + 10)
                _, _, current_count, _ = pipe.execute()
        except Exception as exc:
            if redis_client is None:
                mark_redis_unavailable()
            logger.debug("Redis unavailable (%s); using in-memory window for %s", exc, rule.name)
            if rule.attack_type == AttackType.PORT_SCAN:
                port = str(log_doc.get("target_port") or 0)
                current_count = _fallback_sliding_count(f"ports:{scope}", port, now_ts, cutoff)
            else:
                key = f"win:{rule.attack_type}:{scope}"
                current_count = _fallback_sliding_count(
                    key, f"{now_ts}:{event_id}", now_ts, cutoff
                )

        if current_count < rule.threshold_count:
            continue

        cooldown_key = (
            f"cooldown:{rule.id}:{source_ip}:{system_id}"
            if system_id
            else f"cooldown:{rule.id}:{source_ip}"
        )
        existing_incident_id = None
        try:
            existing_incident_id = r.get(cooldown_key)
        except Exception:
            existing_incident_id = _fallback_get_cooldown(cooldown_key, now_ts)

        if existing_incident_id:
            existing = Incident.objects.filter(
                id=existing_incident_id,
                status__in=[Incident.Status.OPEN, Incident.Status.IN_PROGRESS],
            ).first()
            if existing:
                existing.event_count += 1
                samples = list(existing.sample_log_ids or [])
                if log_id not in samples:
                    samples.append(log_id)
                    existing.sample_log_ids = samples[-25:]
                if not existing.affected_user and affected_user:
                    existing.affected_user = affected_user
                if not existing.system_id and system_id:
                    existing.system_id = system_id
                existing.save(
                    update_fields=["event_count", "sample_log_ids", "affected_user", "system_id"]
                )
                _broadcast_incident("incident.updated", existing)
                matched_incident = existing
                continue

        playbook = RemediationPlaybook.objects.filter(attack_type=attack_type).first()
        system_suffix = f" on {system_id}" if system_id else ""
        incident = Incident.objects.create(
            title=f"{rule.name} from {source_ip}{system_suffix}",
            description=(
                f"Rule '{rule.name}' triggered: {current_count} {attack_type} event(s) "
                f"from {source_ip}{system_suffix} within {rule.window_seconds}s."
            ),
            attack_type=attack_type,
            severity=rule.severity,
            status=Incident.Status.OPEN,
            source_ip=source_ip,
            system_id=system_id,
            affected_user=affected_user,
            rule=rule,
            event_count=int(current_count),
            sample_log_ids=[log_id],
            remediation=playbook,
        )
        IncidentAuditLog.objects.create(
            incident=incident,
            actor=None,
            action=IncidentAuditLog.Action.CREATED,
            details={
                "rule_id": str(rule.id),
                "rule_name": rule.name,
                "trigger_count": int(current_count),
                "window_seconds": rule.window_seconds,
            },
        )
        try:
            r.setex(cooldown_key, max(1, rule.cooldown_seconds), str(incident.id))
        except Exception:
            _fallback_set_cooldown(cooldown_key, str(incident.id), rule.cooldown_seconds, now_ts)

        _broadcast_incident("incident.created", incident)
        matched_incident = incident

    return matched_incident
