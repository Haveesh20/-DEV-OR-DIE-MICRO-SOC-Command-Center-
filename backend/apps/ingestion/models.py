import uuid

from django.conf import settings
from django.db import models


class AttackLogRecord(models.Model):
    """
    Relational fallback storage for attack logs when MongoDB is unavailable
    (e.g., local SQLite development without Docker).
    """

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    event_id = models.CharField(max_length=64, db_index=True)
    timestamp = models.DateTimeField(db_index=True)
    source_ip = models.GenericIPAddressField(db_index=True)
    target_endpoint = models.CharField(max_length=255)
    target_port = models.IntegerField(default=443)
    attack_type = models.CharField(max_length=32, db_index=True)
    severity = models.CharField(max_length=16, default="MEDIUM")
    payload_snippet = models.TextField(blank=True, default="")
    http_method = models.CharField(max_length=16, default="GET")
    status_code = models.IntegerField(default=400)
    geo = models.JSONField(default=dict)
    system_id = models.CharField(max_length=120, blank=True, default="", db_index=True)
    owner_username = models.CharField(max_length=150, blank=True, default="", db_index=True)
    owner_user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="attack_log_records",
    )
    classified = models.BooleanField(default=False)
    incident_id = models.CharField(max_length=64, null=True, blank=True, db_index=True)

    class Meta:
        ordering = ("-timestamp",)
        indexes = [
            models.Index(fields=["owner_user", "-timestamp"]),
            models.Index(fields=["system_id", "-timestamp"]),
        ]

    def to_dict(self) -> dict:
        return {
            "id": str(self.id),
            "event_id": self.event_id,
            "timestamp": self.timestamp.isoformat(),
            "source_ip": self.source_ip,
            "target_endpoint": self.target_endpoint,
            "target_port": self.target_port,
            "attack_type": self.attack_type,
            "severity": self.severity,
            "payload_snippet": self.payload_snippet,
            "http_method": self.http_method,
            "status_code": self.status_code,
            "geo": self.geo,
            "system_id": self.system_id,
            "owner_username": self.owner_username,
            "owner_user_id": str(self.owner_user_id) if self.owner_user_id else None,
            "classified": self.classified,
            "incident_id": self.incident_id,
        }
