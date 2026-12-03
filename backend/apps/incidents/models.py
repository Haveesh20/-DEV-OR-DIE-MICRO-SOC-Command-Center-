import uuid

from django.conf import settings
from django.db import models

from apps.detection.choices import AttackType, Severity
from apps.detection.models import DetectionRule
from apps.remediation.models import RemediationPlaybook


class Incident(models.Model):
    """Tracked security incident escalated from correlated attack logs."""

    class Status(models.TextChoices):
        OPEN = "OPEN", "Open"
        IN_PROGRESS = "IN_PROGRESS", "In Progress"
        RESOLVED = "RESOLVED", "Resolved"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    title = models.CharField(max_length=200)
    description = models.TextField(blank=True)
    attack_type = models.CharField(max_length=32, choices=AttackType.choices)
    severity = models.CharField(max_length=16, choices=Severity.choices, default=Severity.MEDIUM)
    status = models.CharField(max_length=20, choices=Status.choices, default=Status.OPEN)
    source_ip = models.GenericIPAddressField(null=True, blank=True)
    system_id = models.CharField(max_length=120, blank=True, default="", db_index=True)
    affected_user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="affected_incidents",
    )
    rule = models.ForeignKey(
        DetectionRule,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="incidents",
    )
    assigned_to = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="assigned_incidents",
    )
    event_count = models.PositiveIntegerField(default=1)
    sample_log_ids = models.JSONField(default=list)
    remediation = models.ForeignKey(
        RemediationPlaybook,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="incidents",
    )
    detected_at = models.DateTimeField(auto_now_add=True)
    acknowledged_at = models.DateTimeField(null=True, blank=True)
    resolved_at = models.DateTimeField(null=True, blank=True)
    resolution_notes = models.TextField(blank=True)
    reopen_count = models.PositiveIntegerField(default=0)
    resolved_count = models.PositiveIntegerField(default=0)
    last_reopened_at = models.DateTimeField(null=True, blank=True)
    resolved_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="resolved_incidents",
    )
    reopened_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="reopened_incidents",
    )

    class Meta:
        ordering = ("-detected_at",)
        indexes = [
            models.Index(fields=["status", "severity"]),
            models.Index(fields=["source_ip", "detected_at"]),
        ]

    def __str__(self) -> str:
        return f"[{self.severity}] {self.title} ({self.status})"


class IncidentAuditLog(models.Model):
    """Immutable audit trail of every analyst or system action on an incident."""

    class Action(models.TextChoices):
        CREATED = "CREATED", "Created"
        ASSIGNED = "ASSIGNED", "Assigned"
        STATUS_CHANGED = "STATUS_CHANGED", "Status Changed"
        REOPENED = "REOPENED", "Reopened"
        COMMENT_ADDED = "COMMENT_ADDED", "Comment Added"
        ESCALATED = "ESCALATED", "Escalated"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    incident = models.ForeignKey(
        Incident,
        on_delete=models.CASCADE,
        related_name="audit_logs",
    )
    actor = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="incident_actions",
    )
    action = models.CharField(max_length=24, choices=Action.choices)
    details = models.JSONField(default=dict)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ("created_at",)

    def __str__(self) -> str:
        return f"{self.incident_id} - {self.action}"
