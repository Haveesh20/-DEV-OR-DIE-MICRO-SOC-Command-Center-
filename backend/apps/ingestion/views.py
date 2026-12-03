import json
import logging
import re
from datetime import datetime

from django.conf import settings
from django.db.models import Q
from rest_framework import status
from rest_framework.permissions import BasePermission, IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.accounts.permissions import IsAnalystOrAdmin
from apps.incidents.models import Incident
from apps.incidents.serializers import IncidentListSerializer
from apps.ingestion.chatbot import generate_user_chatbot_reply
from apps.ingestion.geoip import CURATED_GEO_IP_MAP
from apps.ingestion.models import AttackLogRecord
from apps.ingestion.mongo import get_attack_logs_collection
from apps.ingestion.redis_client import get_redis
from apps.ingestion.serializers import AttackLogEventSerializer
from apps.ingestion.services import (
    get_user_activity_summary,
    get_user_logs,
    user_incident_queryset,
)
from apps.ingestion.tasks import process_attack_logs_batch, process_single_log_sync

logger = logging.getLogger(__name__)

SIMULATOR_STATE_KEY = "soc:simulator:state"


class HasSimulatorKeyOrAdmin(BasePermission):
    """Allows requests with valid X-Simulator-Key header or authenticated Admin users."""

    message = "Valid simulator API key or Admin credentials required."

    def has_permission(self, request, view) -> bool:
        api_key = request.headers.get("X-Simulator-Key")
        if api_key and api_key == settings.SIMULATOR_API_KEY:
            return True
        user = request.user
        return bool(user and user.is_authenticated and user.is_soc_admin)


class HasSimulatorKeyOrAnalyst(BasePermission):
    def has_permission(self, request, view) -> bool:
        api_key = request.headers.get("X-Simulator-Key")
        if api_key and api_key == settings.SIMULATOR_API_KEY:
            return True
        user = request.user
        return bool(
            user
            and user.is_authenticated
            and (user.is_soc_admin or user.role == user.Role.ANALYST)
        )


def _serialize_mongo_log(doc: dict) -> dict:
    ts = doc.get("timestamp")
    ts_str = ts.isoformat() if isinstance(ts, datetime) else str(ts)
    return {
        "id": str(doc.get("_id", "")),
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


class LogIngestView(APIView):
    """Accepts single or batch attack logs and queues them for async processing."""

    permission_classes = [HasSimulatorKeyOrAdmin]

    def post(self, request):
        raw_payload = request.data
        if isinstance(raw_payload, dict) and "events" in raw_payload:
            events_input = raw_payload["events"]
        elif isinstance(raw_payload, list):
            events_input = raw_payload
        else:
            events_input = [raw_payload]

        if not isinstance(events_input, list) or not events_input:
            return Response(
                {"detail": "Provide at least one attack log event."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        serializer = AttackLogEventSerializer(data=events_input, many=True)
        serializer.is_valid(raise_exception=True)
        validated_events = serializer.validated_data

        use_eager = getattr(settings, "CELERY_TASK_ALWAYS_EAGER", False)
        if use_eager:
            for ev in validated_events:
                process_single_log_sync(ev)
        else:
            try:
                process_attack_logs_batch.delay(validated_events)
            except Exception as exc:
                logger.warning("Celery broker unavailable (%s); processing inline.", exc)
                for ev in validated_events:
                    process_single_log_sync(ev)

        return Response(
            {"accepted": len(validated_events), "status": "queued"},
            status=status.HTTP_202_ACCEPTED,
        )


class SimulatorStateView(APIView):
    """Returns current simulator mode from Redis for the simulator worker and UI."""

    permission_classes = [HasSimulatorKeyOrAnalyst]

    def get(self, request):
        default_state = {"mode": "normal", "attack_type": None}
        try:
            raw = get_redis().get(SIMULATOR_STATE_KEY)
            if raw:
                return Response(json.loads(raw))
        except Exception:
            pass
        return Response(default_state)


class LogListView(APIView):
    """Paginated query of MongoDB attack_logs with filtering."""

    permission_classes = [IsAnalystOrAdmin]

    def get(self, request):
        query: dict = {}

        attack_type = request.query_params.get("attack_type")
        if attack_type:
            query["attack_type"] = attack_type

        severity = request.query_params.get("severity")
        if severity:
            query["severity"] = severity

        source_ip = request.query_params.get("source_ip")
        if source_ip:
            query["source_ip"] = source_ip.strip()

        from_param = request.query_params.get("from")
        to_param = request.query_params.get("to")
        if from_param or to_param:
            ts_filter: dict = {}
            if from_param:
                ts_filter["$gte"] = datetime.fromisoformat(from_param.replace("Z", "+00:00"))
            if to_param:
                ts_filter["$lte"] = datetime.fromisoformat(to_param.replace("Z", "+00:00"))
            query["timestamp"] = ts_filter

        q = request.query_params.get("q")
        if q:
            escaped = re.escape(q.strip())
            query["$or"] = [
                {"source_ip": {"$regex": escaped, "$options": "i"}},
                {"target_endpoint": {"$regex": escaped, "$options": "i"}},
                {"payload_snippet": {"$regex": escaped, "$options": "i"}},
            ]

        try:
            page = max(1, int(request.query_params.get("page", 1)))
        except ValueError:
            page = 1
        try:
            page_size = min(100, max(1, int(request.query_params.get("page_size", 25))))
        except ValueError:
            page_size = 25

        skip = (page - 1) * page_size
        try:
            col = get_attack_logs_collection()
            total = col.count_documents(query)
            cursor = col.find(query).sort("timestamp", -1).skip(skip).limit(page_size)
            results = [_serialize_mongo_log(doc) for doc in cursor]
        except Exception:
            qs = AttackLogRecord.objects.all()
            if attack_type:
                qs = qs.filter(attack_type=attack_type)
            if severity:
                qs = qs.filter(severity=severity)
            if source_ip:
                qs = qs.filter(source_ip=source_ip.strip())
            if q:
                q_str = q.strip()
                qs = qs.filter(
                    Q(source_ip__icontains=q_str)
                    | Q(target_endpoint__icontains=q_str)
                    | Q(payload_snippet__icontains=q_str)
                )
            total = qs.count()
            results = [rec.to_dict() for rec in qs[skip : skip + page_size]]

        return Response(
            {
                "count": total,
                "page": page,
                "page_size": page_size,
                "results": results,
            }
        )


class UserMyLogsView(APIView):
    """Returns only the logs captured from the authenticated user's own system, with condition."""

    permission_classes = [IsAuthenticated]

    def get(self, request):
        try:
            page = max(1, int(request.query_params.get("page", 1)))
        except ValueError:
            page = 1
        try:
            page_size = min(100, max(1, int(request.query_params.get("page_size", 25))))
        except ValueError:
            page_size = 25

        payload = get_user_logs(
            request.user,
            attack_type=request.query_params.get("attack_type", ""),
            severity=request.query_params.get("severity", ""),
            condition=request.query_params.get("condition", ""),
            q=request.query_params.get("q", ""),
            page=page,
            page_size=page_size,
        )
        return Response(payload)


class UserMySummaryView(APIView):
    """Returns personal system security posture and incident resolution progress."""

    permission_classes = [IsAuthenticated]

    def get(self, request):
        return Response(get_user_activity_summary(request.user))


class UserMyResolvedIncidentsView(APIView):
    """Returns resolved incidents strictly for the authenticated user's system with tracking."""

    permission_classes = [IsAuthenticated]

    def get(self, request):
        qs = (
            user_incident_queryset(request.user)
            .filter(status=Incident.Status.RESOLVED)
            .order_by("-resolved_at", "-detected_at")
        )
        severity = request.query_params.get("severity")
        if severity:
            qs = qs.filter(severity=severity)
        attack_type = request.query_params.get("attack_type")
        if attack_type:
            qs = qs.filter(attack_type=attack_type)
        if request.query_params.get("reopened_only") == "true":
            qs = qs.filter(reopen_count__gt=0)

        results = IncidentListSerializer(qs, many=True).data
        return Response({"count": len(results), "results": results})


class UserActivityChatView(APIView):
    """Chatbot endpoint answering a user's questions about their own system's activity."""

    permission_classes = [IsAuthenticated]

    def post(self, request):
        message = str(request.data.get("message", "")).strip()
        if not message:
            return Response(
                {"detail": "Provide a question or message."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        return Response(generate_user_chatbot_reply(request.user, message))


class UserMySimulateView(APIView):
    """Generates sample telemetry for the authenticated user's own system for verification/demo."""

    permission_classes = [IsAuthenticated]

    def post(self, request):
        import random
        import uuid
        from datetime import UTC

        user = request.user
        system_id = user.system_id or f"sys-{user.username.lower()}"
        ip, geo = random.choice(list(CURATED_GEO_IP_MAP.items()))
        now_iso = datetime.now(UTC).isoformat()
        sample_events = [
            {
                "event_id": str(uuid.uuid4()),
                "timestamp": now_iso,
                "source_ip": ip,
                "target_endpoint": "/api/v1/auth/login",
                "target_port": 443,
                "attack_type": "BRUTE_FORCE",
                "severity": "MEDIUM",
                "payload_snippet": f"Failed login attempt for user '{user.username}'",
                "http_method": "POST",
                "status_code": 401,
                "geo": geo,
                "system_id": system_id,
                "owner_username": user.username,
            },
            {
                "event_id": str(uuid.uuid4()),
                "timestamp": now_iso,
                "source_ip": ip,
                "target_endpoint": "/api/v1/orders/lookup",
                "target_port": 443,
                "attack_type": "SQLI",
                "severity": "CRITICAL",
                "payload_snippet": "' UNION SELECT username, password_hash FROM accounts_user --",
                "http_method": "POST",
                "status_code": 400,
                "geo": geo,
                "system_id": system_id,
                "owner_username": user.username,
            },
            {
                "event_id": str(uuid.uuid4()),
                "timestamp": now_iso,
                "source_ip": ip,
                "target_endpoint": "/api/v1/orders/lookup",
                "target_port": 443,
                "attack_type": "SQLI",
                "severity": "HIGH",
                "payload_snippet": "' OR '1'='1' --",
                "http_method": "POST",
                "status_code": 400,
                "geo": geo,
                "system_id": system_id,
                "owner_username": user.username,
            },
        ]
        for ev in sample_events:
            process_single_log_sync(ev)

        return Response(
            {
                "ingested": len(sample_events),
                "summary": get_user_activity_summary(user),
            },
            status=status.HTTP_201_CREATED,
        )
