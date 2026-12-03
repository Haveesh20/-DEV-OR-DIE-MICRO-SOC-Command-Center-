import logging
import re
from datetime import datetime

from django.db.models import Q

from apps.incidents.models import Incident
from apps.ingestion.models import AttackLogRecord
from apps.ingestion.mongo import get_attack_logs_collection

logger = logging.getLogger(__name__)

CONDITION_LABELS = {
    "MONITORED": "Monitored — No Escalated Incident",
    "OPEN": "Flagged — Open (Awaiting Analyst)",
    "IN_PROGRESS": "Under Investigation (Analyst Active)",
    "RESOLVED": "Solved / Resolved",
}


def serialize_log_doc(doc: dict) -> dict:
    ts = doc.get("timestamp")
    ts_str = ts.isoformat() if isinstance(ts, datetime) else str(ts)
    return {
        "id": str(doc.get("_id", doc.get("id", ""))),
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


def _user_mongo_owner_filter(user) -> dict:
    clauses: list[dict] = [
        {"owner_user_id": str(user.id)},
        {"owner_username": user.username},
    ]
    if getattr(user, "system_id", ""):
        clauses.append({"system_id": user.system_id})
    return {"$or": clauses}


def _user_sql_owner_filter(user) -> Q:
    q_filter = Q(owner_user=user) | Q(owner_username__iexact=user.username)
    if getattr(user, "system_id", ""):
        q_filter |= Q(system_id__iexact=user.system_id)
    return q_filter


def user_incident_queryset(user):
    q_filter = Q(affected_user=user)
    if getattr(user, "system_id", ""):
        q_filter |= Q(system_id__iexact=user.system_id)
    return (
        Incident.objects.select_related(
            "assigned_to",
            "affected_user",
            "resolved_by",
            "reopened_by",
            "rule",
            "remediation",
        )
        .prefetch_related("audit_logs__actor")
        .filter(q_filter)
    )


def _fetch_raw_logs_for_user(
    user,
    attack_type: str = "",
    severity: str = "",
    q: str = "",
    mongo_col=None,
) -> list[dict]:
    """Fetch all matching logs strictly owned by `user` from MongoDB (or SQLite fallback)."""
    try:
        col = mongo_col if mongo_col is not None else get_attack_logs_collection()
        and_filters: list[dict] = [_user_mongo_owner_filter(user)]
        if attack_type:
            and_filters.append({"attack_type": attack_type})
        if severity:
            and_filters.append({"severity": severity})
        if q:
            escaped = re.escape(q.strip())
            and_filters.append(
                {
                    "$or": [
                        {"source_ip": {"$regex": escaped, "$options": "i"}},
                        {"target_endpoint": {"$regex": escaped, "$options": "i"}},
                        {"payload_snippet": {"$regex": escaped, "$options": "i"}},
                        {"system_id": {"$regex": escaped, "$options": "i"}},
                    ]
                }
            )
        query = and_filters[0] if len(and_filters) == 1 else {"$and": and_filters}
        cursor = col.find(query).sort("timestamp", -1).limit(500)
        return [serialize_log_doc(doc) for doc in cursor]
    except Exception as exc:
        logger.debug("MongoDB unavailable for user logs (%s); querying SQL fallback.", exc)
        qs = AttackLogRecord.objects.filter(_user_sql_owner_filter(user))
        if attack_type:
            qs = qs.filter(attack_type=attack_type)
        if severity:
            qs = qs.filter(severity=severity)
        if q:
            q_str = q.strip()
            qs = qs.filter(
                Q(source_ip__icontains=q_str)
                | Q(target_endpoint__icontains=q_str)
                | Q(payload_snippet__icontains=q_str)
                | Q(system_id__icontains=q_str)
            )
        return [rec.to_dict() for rec in qs[:500]]


def _enrich_logs_with_conditions(logs: list[dict]) -> list[dict]:
    incident_ids = {log["incident_id"] for log in logs if log.get("incident_id")}
    incidents_by_id: dict[str, Incident] = {}
    if incident_ids:
        for inc in Incident.objects.select_related("assigned_to", "remediation").filter(
            id__in=incident_ids
        ):
            incidents_by_id[str(inc.id)] = inc

    enriched: list[dict] = []
    for log in logs:
        inc_id = log.get("incident_id")
        inc = incidents_by_id.get(str(inc_id)) if inc_id else None
        if inc is not None:
            cond = inc.status
            inc_status = inc.status
            inc_title = inc.title
            analyst = inc.assigned_to.username if inc.assigned_to else None
            notes = inc.resolution_notes or ""
            resolved_at = inc.resolved_at.isoformat() if inc.resolved_at else None
            remediation_summary = inc.remediation.summary if inc.remediation else None
        else:
            cond = "MONITORED"
            inc_status = None
            inc_title = None
            analyst = None
            notes = ""
            resolved_at = None
            remediation_summary = None

        enriched.append(
            {
                **log,
                "condition": cond,
                "condition_label": CONDITION_LABELS.get(cond, cond),
                "incident_status": inc_status,
                "incident_title": inc_title,
                "assigned_analyst": analyst,
                "resolution_notes": notes,
                "resolved_at": resolved_at,
                "remediation_summary": remediation_summary,
            }
        )
    return enriched


def get_user_logs(
    user,
    attack_type: str = "",
    severity: str = "",
    condition: str = "",
    q: str = "",
    page: int = 1,
    page_size: int = 25,
    mongo_col=None,
) -> dict:
    raw_logs = _fetch_raw_logs_for_user(
        user,
        attack_type=attack_type,
        severity=severity,
        q=q,
        mongo_col=mongo_col,
    )
    enriched = _enrich_logs_with_conditions(raw_logs)

    if condition:
        enriched = [item for item in enriched if item["condition"] == condition]

    total = len(enriched)
    start = (page - 1) * page_size
    end = start + page_size

    return {
        "count": total,
        "page": page,
        "page_size": page_size,
        "system_id": getattr(user, "system_id", "") or f"sys-{user.username}",
        "results": enriched[start:end],
    }


def get_user_activity_summary(user, mongo_col=None) -> dict:
    raw_logs = _fetch_raw_logs_for_user(user, mongo_col=mongo_col)
    enriched = _enrich_logs_with_conditions(raw_logs)

    condition_breakdown = {"MONITORED": 0, "OPEN": 0, "IN_PROGRESS": 0, "RESOLVED": 0}
    severity_breakdown = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    attack_type_breakdown = {"BRUTE_FORCE": 0, "SQLI": 0, "XSS": 0, "PORT_SCAN": 0}

    for log in enriched:
        cond = log["condition"]
        condition_breakdown[cond] = condition_breakdown.get(cond, 0) + 1
        sev = log.get("severity", "MEDIUM")
        severity_breakdown[sev] = severity_breakdown.get(sev, 0) + 1
        at = log.get("attack_type", "")
        if at in attack_type_breakdown:
            attack_type_breakdown[at] += 1

    incidents_qs = user_incident_queryset(user)
    incidents_list = list(incidents_qs[:20])
    total_inc = incidents_qs.count()
    open_inc = incidents_qs.filter(status=Incident.Status.OPEN).count()
    in_progress_inc = incidents_qs.filter(status=Incident.Status.IN_PROGRESS).count()
    resolved_inc = incidents_qs.filter(status=Incident.Status.RESOLVED).count()
    solved_pct = round((resolved_inc / total_inc) * 100, 1) if total_inc > 0 else 0.0

    latest_incidents = []
    for inc in incidents_list[:10]:
        latest_incidents.append(
            {
                "id": str(inc.id),
                "title": inc.title,
                "attack_type": inc.attack_type,
                "severity": inc.severity,
                "status": inc.status,
                "source_ip": inc.source_ip,
                "system_id": inc.system_id,
                "event_count": inc.event_count,
                "detected_at": inc.detected_at.isoformat() if inc.detected_at else None,
                "acknowledged_at": inc.acknowledged_at.isoformat() if inc.acknowledged_at else None,
                "resolved_at": inc.resolved_at.isoformat() if inc.resolved_at else None,
                "assigned_to_username": inc.assigned_to.username if inc.assigned_to else None,
                "resolved_by_username": inc.resolved_by.username if inc.resolved_by else None,
                "reopen_count": inc.reopen_count,
                "resolved_count": inc.resolved_count,
                "resolution_notes": inc.resolution_notes,
                "remediation": (
                    {
                        "owasp_category": inc.remediation.owasp_category,
                        "mitre_technique": inc.remediation.mitre_technique,
                        "summary": inc.remediation.summary,
                        "immediate_steps": inc.remediation.immediate_steps,
                    }
                    if inc.remediation
                    else None
                ),
            }
        )

    return {
        "username": user.username,
        "system_id": getattr(user, "system_id", "") or f"sys-{user.username}",
        "total_logs": len(enriched),
        "escalated_logs": len(enriched) - condition_breakdown["MONITORED"],
        "monitored_logs": condition_breakdown["MONITORED"],
        "condition_breakdown": condition_breakdown,
        "severity_breakdown": severity_breakdown,
        "attack_type_breakdown": attack_type_breakdown,
        "incidents": {
            "total": total_inc,
            "open": open_inc,
            "in_progress": in_progress_inc,
            "resolved": resolved_inc,
            "active": open_inc + in_progress_inc,
            "solved_percentage": solved_pct,
            "has_incidents": total_inc > 0,
        },
        "latest_incidents": latest_incidents,
        "recent_logs": enriched[:8],
    }
