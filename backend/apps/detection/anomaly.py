import logging
import math
from datetime import datetime, timedelta, timezone

from apps.detection.choices import AttackType, Severity
from apps.incidents.models import Incident, IncidentAuditLog
from apps.ingestion.redis_client import get_redis
from apps.remediation.models import RemediationPlaybook

logger = logging.getLogger(__name__)

MIN_ANOMALY_FLOOR = 30
BASELINE_MINUTES = 29


def evaluate_anomaly_spike(redis_client=None, now: datetime | None = None) -> dict | None:
    """
    Compute rolling mean and standard deviation over recent 1-minute event buckets.
    Returns spike payload and broadcasts alert if current_rate > max(MIN_FLOOR, mu + 2.5*sigma).
    """
    r = redis_client or get_redis()
    ref_time = now or datetime.now(timezone.utc)

    current_key = f"rate:minute:{ref_time.strftime('%Y%m%d%H%M')}"
    baseline_keys = [
        f"rate:minute:{(ref_time - timedelta(minutes=i)).strftime('%Y%m%d%H%M')}"
        for i in range(1, BASELINE_MINUTES + 1)
    ]

    try:
        current_raw = r.get(current_key)
        current_rate = int(current_raw) if current_raw else 0
        baseline_raw = r.mget(baseline_keys)
        baseline_values = [int(v) if v else 0 for v in baseline_raw]
    except Exception as exc:
        logger.warning("Failed to read anomaly rate buckets from Redis: %s", exc)
        return None

    mean = sum(baseline_values) / len(baseline_values)
    variance = sum((x - mean) ** 2 for x in baseline_values) / len(baseline_values)
    std_dev = math.sqrt(variance)
    threshold = max(MIN_ANOMALY_FLOOR, mean + 2.5 * std_dev)

    if current_rate <= threshold:
        return None

    z_score = (current_rate - mean) / std_dev if std_dev > 0 else round(current_rate / max(mean, 1.0), 2)
    payload = {
        "current_rate": current_rate,
        "baseline_mean": round(mean, 2),
        "std_dev": round(std_dev, 2),
        "z_score": round(z_score, 2),
        "threshold": round(threshold, 2),
        "timestamp": ref_time.isoformat(),
    }

    # Avoid spamming anomaly alerts/incidents within 45s
    try:
        if r.get("cooldown:anomaly_spike"):
            return payload
        r.setex("cooldown:anomaly_spike", 45, "1")
    except Exception:
        pass

    playbook = RemediationPlaybook.objects.filter(attack_type=AttackType.ANOMALY_SPIKE).first()
    incident = Incident.objects.create(
        title=f"Volumetric Anomaly Spike ({current_rate} events/min)",
        description=(
            f"Traffic rate {current_rate}/min exceeded threshold {threshold:.1f}/min "
            f"(baseline mean={mean:.1f}, z-score={z_score:.2f})."
        ),
        attack_type=AttackType.ANOMALY_SPIKE,
        severity=Severity.CRITICAL if current_rate >= threshold * 1.5 else Severity.HIGH,
        status=Incident.Status.OPEN,
        source_ip=None,
        rule=None,
        event_count=current_rate,
        sample_log_ids=[],
        remediation=playbook,
    )
    IncidentAuditLog.objects.create(
        incident=incident,
        actor=None,
        action=IncidentAuditLog.Action.ESCALATED,
        details=payload,
    )

    try:
        from apps.realtime.broadcaster import broadcast_event

        broadcast_event("anomaly.spike", payload)
        broadcast_event(
            "incident.created",
            {
                "id": str(incident.id),
                "title": incident.title,
                "attack_type": incident.attack_type,
                "severity": incident.severity,
                "status": incident.status,
                "source_ip": incident.source_ip,
                "event_count": incident.event_count,
                "detected_at": incident.detected_at.isoformat() if incident.detected_at else None,
                "assigned_to_id": None,
            },
        )
    except Exception as exc:
        logger.debug("WebSocket broadcast skipped for anomaly spike: %s", exc)

    return payload
