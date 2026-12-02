import json
import logging
import re
from datetime import datetime

from django.conf import settings
from rest_framework import status
from rest_framework.permissions import BasePermission
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.accounts.permissions import IsAnalystOrAdmin
from apps.ingestion.mongo import get_attack_logs_collection
from apps.ingestion.redis_client import get_redis
from apps.ingestion.serializers import AttackLogEventSerializer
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
        col = get_attack_logs_collection()
        total = col.count_documents(query)
        cursor = col.find(query).sort("timestamp", -1).skip(skip).limit(page_size)
        results = [_serialize_mongo_log(doc) for doc in cursor]

        return Response(
            {
                "count": total,
                "page": page,
                "page_size": page_size,
                "results": results,
            }
        )
