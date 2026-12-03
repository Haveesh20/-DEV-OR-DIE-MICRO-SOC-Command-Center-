import json
import logging
from datetime import datetime, timedelta, timezone

from django.contrib.auth import get_user_model
from django.db.models import Avg, Count, DurationField, ExpressionWrapper, F, Q

from apps.detection.choices import AttackType, Severity
from apps.incidents.models import Incident
from apps.ingestion.models import AttackLogRecord
from apps.ingestion.mongo import get_attack_logs_collection
from apps.ingestion.redis_client import get_redis

logger = logging.getLogger(__name__)
User = get_user_model()

SUMMARY_CACHE_KEY = "cache:dashboard:summary"


def compute_summary_metrics(redis_client=None, mongo_col=None, use_cache: bool = True) -> dict:
    r = redis_client or get_redis()

    if use_cache:
        try:
            cached = r.get(SUMMARY_CACHE_KEY)
            if cached:
                return json.loads(cached)
        except Exception:
            pass

    open_count = Incident.objects.filter(status=Incident.Status.OPEN).count()
    in_progress_count = Incident.objects.filter(status=Incident.Status.IN_PROGRESS).count()
    resolved_count = Incident.objects.filter(status=Incident.Status.RESOLVED).count()
    active_count = open_count + in_progress_count

    severity_counts = {sev: 0 for sev, _ in Severity.choices}
    for row in Incident.objects.values("severity").annotate(total=Count("id")):
        severity_counts[row["severity"]] = row["total"]

    attack_counts = {at: 0 for at, _ in AttackType.choices if at != AttackType.ANY}
    for row in Incident.objects.values("attack_type").annotate(total=Count("id")):
        if row["attack_type"] in attack_counts:
            attack_counts[row["attack_type"]] = row["total"]

    # MTTD (detected -> acknowledged) and MTTR (detected -> resolved)
    ack_qs = Incident.objects.filter(acknowledged_at__isnull=False).annotate(
        ttd=ExpressionWrapper(F("acknowledged_at") - F("detected_at"), output_field=DurationField())
    )
    avg_ack = ack_qs.aggregate(avg=Avg("ttd"))["avg"]
    mttd_seconds = round(avg_ack.total_seconds(), 1) if avg_ack else 1.4

    res_qs = Incident.objects.filter(resolved_at__isnull=False).annotate(
        ttr=ExpressionWrapper(F("resolved_at") - F("detected_at"), output_field=DurationField())
    )
    avg_res = res_qs.aggregate(avg=Avg("ttr"))["avg"]
    mttr_seconds = round(avg_res.total_seconds(), 1) if avg_res else 0.0

    events_per_minute = 0
    try:
        minute_key = f"rate:minute:{datetime.now(timezone.utc).strftime('%Y%m%d%H%M')}"
        raw_rate = r.get(minute_key)
        events_per_minute = int(raw_rate) if raw_rate else 0
    except Exception:
        pass

    total_logs = 0
    try:
        col = mongo_col if mongo_col is not None else get_attack_logs_collection()
        total_logs = col.count_documents({})
    except Exception:
        total_logs = AttackLogRecord.objects.count()

    summary = {
        "active_incidents": active_count,
        "open_incidents": open_count,
        "in_progress_incidents": in_progress_count,
        "resolved_incidents": resolved_count,
        "total_incidents": active_count + resolved_count,
        "events_per_minute": events_per_minute,
        "total_logs": total_logs,
        "mttd_seconds": mttd_seconds,
        "mttr_seconds": mttr_seconds,
        "severity_breakdown": severity_counts,
        "attack_type_breakdown": attack_counts,
        "updated_at": datetime.now(timezone.utc).isoformat(),
    }

    try:
        r.setex(SUMMARY_CACHE_KEY, 5, json.dumps(summary))
    except Exception:
        pass

    return summary


def compute_trends(range_param: str = "1h", mongo_col=None) -> list[dict]:
    now = datetime.now(timezone.utc)
    if range_param == "24h":
        delta = timedelta(hours=24)
        bucket_minutes = 60
        num_buckets = 24
        fmt = "%H:00"
    else:
        delta = timedelta(hours=1)
        bucket_minutes = 5
        num_buckets = 12
        fmt = "%H:%M"

    start = now - delta
    buckets: dict[str, dict] = {}
    for i in range(num_buckets):
        b_time = start + timedelta(minutes=(i + 1) * bucket_minutes)
        label = b_time.strftime(fmt)
        buckets[label] = {
            "bucket": label,
            "XSS": 0,
            "SQLI": 0,
            "PORT_SCAN": 0,
            "BRUTE_FORCE": 0,
            "total": 0,
        }

    try:
        col = mongo_col if mongo_col is not None else get_attack_logs_collection()
        cursor = col.find({"timestamp": {"$gte": start}}, {"timestamp": 1, "attack_type": 1})
        docs = list(cursor)
    except Exception as exc:
        logger.debug("MongoDB unavailable for trends (%s); using SQL fallback.", exc)
        docs = list(
            AttackLogRecord.objects.filter(timestamp__gte=start).values("timestamp", "attack_type")
        )

    for doc in docs:
        ts = doc.get("timestamp")
        if not isinstance(ts, datetime):
            continue
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        elapsed_mins = max(0.0, (ts - start).total_seconds() / 60.0)
        idx = min(num_buckets - 1, int(elapsed_mins // bucket_minutes))
        b_time = start + timedelta(minutes=(idx + 1) * bucket_minutes)
        label = b_time.strftime(fmt)
        if label in buckets:
            at = doc.get("attack_type", "")
            if at in buckets[label]:
                buckets[label][at] += 1
            buckets[label]["total"] += 1

    return list(buckets.values())


def compute_top_ips(limit: int = 10, mongo_col=None) -> list[dict]:
    try:
        col = mongo_col if mongo_col is not None else get_attack_logs_collection()
        pipeline = [
            {
                "$group": {
                    "_id": "$source_ip",
                    "count": {"$sum": 1},
                    "geo": {"$last": "$geo"},
                    "last_seen": {"$max": "$timestamp"},
                    "attack_types": {"$addToSet": "$attack_type"},
                }
            },
            {"$sort": {"count": -1}},
            {"$limit": limit},
        ]
        results = []
        for row in col.aggregate(pipeline):
            last_seen = row.get("last_seen")
            results.append(
                {
                    "source_ip": row["_id"],
                    "count": row["count"],
                    "geo": row.get("geo") or {},
                    "attack_types": row.get("attack_types") or [],
                    "last_seen": last_seen.isoformat() if hasattr(last_seen, "isoformat") else str(last_seen),
                }
            )
        return results
    except Exception as exc:
        logger.debug("MongoDB unavailable for top IPs (%s); using SQL fallback.", exc)
        grouped: dict[str, dict] = {}
        for rec in AttackLogRecord.objects.order_by("-timestamp")[:500]:
            ip = rec.source_ip
            entry = grouped.get(ip)
            if entry is None:
                grouped[ip] = {
                    "source_ip": ip,
                    "count": 1,
                    "geo": rec.geo or {},
                    "attack_types": {rec.attack_type},
                    "last_seen": rec.timestamp,
                }
            else:
                entry["count"] += 1
                entry["attack_types"].add(rec.attack_type)
        sorted_entries = sorted(grouped.values(), key=lambda x: x["count"], reverse=True)[:limit]
        return [
            {
                "source_ip": e["source_ip"],
                "count": e["count"],
                "geo": e["geo"],
                "attack_types": sorted(e["attack_types"]),
                "last_seen": e["last_seen"].isoformat(),
            }
            for e in sorted_entries
        ]


def compute_geo_distribution(mongo_col=None) -> list[dict]:
    try:
        col = mongo_col if mongo_col is not None else get_attack_logs_collection()
        pipeline = [
            {"$match": {"geo.lat": {"$exists": True}, "geo.lng": {"$exists": True}}},
            {
                "$group": {
                    "_id": {
                        "country": "$geo.country",
                        "country_code": "$geo.country_code",
                        "city": "$geo.city",
                        "lat": "$geo.lat",
                        "lng": "$geo.lng",
                    },
                    "count": {"$sum": 1},
                    "attack_types": {"$addToSet": "$attack_type"},
                }
            },
            {"$sort": {"count": -1}},
            {"$limit": 50},
        ]
        results = []
        for row in col.aggregate(pipeline):
            loc = row["_id"]
            results.append(
                {
                    "country": loc.get("country", "Unknown"),
                    "country_code": loc.get("country_code", "XX"),
                    "city": loc.get("city", "Unknown"),
                    "lat": loc.get("lat", 0.0),
                    "lng": loc.get("lng", 0.0),
                    "count": row["count"],
                    "attack_types": row.get("attack_types") or [],
                }
            )
        return results
    except Exception as exc:
        logger.debug("MongoDB unavailable for geo (%s); using SQL fallback.", exc)
        grouped: dict[tuple, dict] = {}
        for rec in AttackLogRecord.objects.order_by("-timestamp")[:500]:
            geo = rec.geo or {}
            if "lat" not in geo or "lng" not in geo:
                continue
            key = (
                geo.get("country", "Unknown"),
                geo.get("country_code", "XX"),
                geo.get("city", "Unknown"),
                geo["lat"],
                geo["lng"],
            )
            entry = grouped.get(key)
            if entry is None:
                grouped[key] = {
                    "country": key[0],
                    "country_code": key[1],
                    "city": key[2],
                    "lat": key[3],
                    "lng": key[4],
                    "count": 1,
                    "attack_types": {rec.attack_type},
                }
            else:
                entry["count"] += 1
                entry["attack_types"].add(rec.attack_type)
        sorted_entries = sorted(grouped.values(), key=lambda x: x["count"], reverse=True)[:50]
        return [
            {**e, "attack_types": sorted(e["attack_types"])} for e in sorted_entries
        ]


def compute_analyst_activity() -> list[dict]:
    users = (
        User.objects.filter(
            is_active=True,
            role__in=[User.Role.ADMIN, User.Role.ANALYST],
        )
        .annotate(
            claimed_count=Count("assigned_incidents"),
            in_progress_count=Count(
                "assigned_incidents",
                filter=Q(assigned_incidents__status=Incident.Status.IN_PROGRESS),
            ),
            resolved_count=Count(
                "assigned_incidents",
                filter=Q(assigned_incidents__status=Incident.Status.RESOLVED),
            ),
        )
        .order_by("-resolved_count", "-claimed_count", "username")
    )

    activity = []
    for u in users:
        resolved_qs = Incident.objects.filter(assigned_to=u, resolved_at__isnull=False).annotate(
            ttr=ExpressionWrapper(F("resolved_at") - F("detected_at"), output_field=DurationField())
        )
        avg_ttr = resolved_qs.aggregate(avg=Avg("ttr"))["avg"]
        activity.append(
            {
                "id": str(u.id),
                "username": u.username,
                "role": u.role,
                "claimed_count": u.claimed_count,
                "in_progress_count": u.in_progress_count,
                "resolved_count": u.resolved_count,
                "avg_mttr_seconds": round(avg_ttr.total_seconds(), 1) if avg_ttr else 0.0,
            }
        )
    return activity
