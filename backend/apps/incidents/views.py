import logging

from django.contrib.auth import get_user_model
from django.utils import timezone
from rest_framework import generics, status
from rest_framework.exceptions import PermissionDenied, ValidationError
from rest_framework.response import Response

from apps.accounts.permissions import IsAnalystOrAdmin
from apps.incidents.models import Incident, IncidentAuditLog
from apps.incidents.serializers import (
    IncidentDetailSerializer,
    IncidentListSerializer,
    IncidentUpdateSerializer,
)
from apps.ingestion.redis_client import get_redis

logger = logging.getLogger(__name__)
User = get_user_model()

VALID_TRANSITIONS = {
    Incident.Status.OPEN: {
        Incident.Status.OPEN,
        Incident.Status.IN_PROGRESS,
        Incident.Status.RESOLVED,
    },
    Incident.Status.IN_PROGRESS: {
        Incident.Status.IN_PROGRESS,
        Incident.Status.RESOLVED,
        Incident.Status.OPEN,
    },
    Incident.Status.RESOLVED: {
        Incident.Status.RESOLVED,
        Incident.Status.IN_PROGRESS,
        Incident.Status.OPEN,
    },
}


class IncidentListView(generics.ListAPIView):
    """List and filter tracked security incidents."""

    serializer_class = IncidentListSerializer
    permission_classes = [IsAnalystOrAdmin]

    def get_queryset(self):
        qs = (
            Incident.objects.select_related(
                "assigned_to",
                "affected_user",
                "resolved_by",
                "reopened_by",
                "rule",
            )
            .prefetch_related("audit_logs__actor")
            .all()
        )
        params = self.request.query_params

        if params.get("status"):
            qs = qs.filter(status=params["status"])
            if params["status"] == Incident.Status.RESOLVED:
                qs = qs.order_by("-resolved_at", "-detected_at")
        if params.get("exclude_status"):
            qs = qs.exclude(status=params["exclude_status"])
        if params.get("severity"):
            qs = qs.filter(severity=params["severity"])
        if params.get("attack_type"):
            qs = qs.filter(attack_type=params["attack_type"])
        if params.get("reopened_only") == "true":
            qs = qs.filter(reopen_count__gt=0)
        if params.get("assigned_to"):
            val = params["assigned_to"]
            if val == "unassigned":
                qs = qs.filter(assigned_to__isnull=True)
            elif val == "me":
                qs = qs.filter(assigned_to=self.request.user)
            else:
                qs = qs.filter(assigned_to_id=val)

        return qs


class IncidentDetailView(generics.RetrieveUpdateAPIView):
    """Retrieve incident details (with logs & remediation) or transition/assign/comment."""

    queryset = Incident.objects.select_related(
        "assigned_to",
        "affected_user",
        "resolved_by",
        "reopened_by",
        "rule",
        "remediation",
    ).prefetch_related("audit_logs__actor")
    permission_classes = [IsAnalystOrAdmin]

    def get_serializer_class(self):
        if self.request.method == "PATCH":
            return IncidentUpdateSerializer
        return IncidentDetailSerializer

    def patch(self, request, *args, **kwargs):
        incident = self.get_object()
        serializer = IncidentUpdateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data
        user = request.user

        # Handle assignee updates with RBAC enforcement
        if "assigned_to" in data:
            target_user_id = data["assigned_to"]
            if target_user_id is None:
                if not user.is_soc_admin and incident.assigned_to_id != user.id:
                    raise PermissionDenied("Only Admins can unassign another analyst's incident.")
                incident.assigned_to = None
                IncidentAuditLog.objects.create(
                    incident=incident,
                    actor=user,
                    action=IncidentAuditLog.Action.ASSIGNED,
                    details={"assigned_to": None},
                )
            else:
                if not user.is_soc_admin and str(target_user_id) != str(user.id):
                    raise PermissionDenied("Analysts can only claim incidents for themselves.")
                target_user = User.objects.filter(id=target_user_id, is_active=True).first()
                if not target_user:
                    raise ValidationError({"assigned_to": "Target user not found or inactive."})
                incident.assigned_to = target_user
                if incident.status == Incident.Status.OPEN and "status" not in data:
                    incident.status = Incident.Status.IN_PROGRESS
                    incident.acknowledged_at = incident.acknowledged_at or timezone.now()
                IncidentAuditLog.objects.create(
                    incident=incident,
                    actor=user,
                    action=IncidentAuditLog.Action.ASSIGNED,
                    details={"assigned_to": target_user.username},
                )

        # Handle status transitions
        if "status" in data:
            new_status = data["status"]
            old_status = incident.status
            if new_status != old_status:
                allowed = VALID_TRANSITIONS.get(old_status, set())
                if new_status not in allowed and not user.is_soc_admin:
                    raise ValidationError(
                        {"status": f"Invalid transition from {old_status} to {new_status}."}
                    )

                if not user.is_soc_admin and incident.assigned_to_id not in (None, user.id):
                    raise PermissionDenied(
                        "You can only transition incidents assigned to you or unassigned."
                    )

                incident.status = new_status
                now = timezone.now()
                if old_status == Incident.Status.RESOLVED and new_status in (
                    Incident.Status.OPEN,
                    Incident.Status.IN_PROGRESS,
                ):
                    incident.reopen_count += 1
                    incident.last_reopened_at = now
                    incident.reopened_by = user
                    IncidentAuditLog.objects.create(
                        incident=incident,
                        actor=user,
                        action=IncidentAuditLog.Action.REOPENED,
                        details={
                            "from": old_status,
                            "to": new_status,
                            "reopen_count": incident.reopen_count,
                        },
                    )
                else:
                    if new_status == Incident.Status.IN_PROGRESS and not incident.acknowledged_at:
                        incident.acknowledged_at = now
                        if incident.assigned_to is None:
                            incident.assigned_to = user
                    elif new_status == Incident.Status.RESOLVED:
                        if not incident.acknowledged_at:
                            incident.acknowledged_at = now
                        incident.resolved_at = now
                        incident.resolved_by = user
                        incident.resolved_count += 1

                    IncidentAuditLog.objects.create(
                        incident=incident,
                        actor=user,
                        action=IncidentAuditLog.Action.STATUS_CHANGED,
                        details={
                            "from": old_status,
                            "to": new_status,
                            **(
                                {"resolved_count": incident.resolved_count}
                                if new_status == Incident.Status.RESOLVED
                                else {}
                            ),
                        },
                    )

        if "resolution_notes" in data:
            incident.resolution_notes = data["resolution_notes"]

        if "comment" in data:
            IncidentAuditLog.objects.create(
                incident=incident,
                actor=user,
                action=IncidentAuditLog.Action.COMMENT_ADDED,
                details={"comment": data["comment"]},
            )

        incident.save()

        try:
            get_redis().delete("cache:dashboard:summary")
        except Exception:
            pass

        try:
            from apps.realtime.broadcaster import broadcast_event

            broadcast_event(
                "incident.updated",
                {
                    "id": str(incident.id),
                    "title": incident.title,
                    "attack_type": incident.attack_type,
                    "severity": incident.severity,
                    "status": incident.status,
                    "source_ip": incident.source_ip,
                    "event_count": incident.event_count,
                    "reopen_count": incident.reopen_count,
                    "resolved_count": incident.resolved_count,
                    "detected_at": (
                        incident.detected_at.isoformat() if incident.detected_at else None
                    ),
                    "resolved_at": (
                        incident.resolved_at.isoformat() if incident.resolved_at else None
                    ),
                    "assigned_to_id": (
                        str(incident.assigned_to_id) if incident.assigned_to_id else None
                    ),
                },
            )
        except Exception as exc:
            logger.debug("WebSocket broadcast skipped: %s", exc)

        # Refresh from DB with prefetch_related so newly created audit logs are included
        incident = self.get_queryset().get(pk=incident.pk)
        detail_serializer = IncidentDetailSerializer(incident)
        return Response(detail_serializer.data, status=status.HTTP_200_OK)
