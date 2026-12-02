import uuid

from django.conf import settings
from django.db import models

from .choices import AttackType, Severity


class DetectionRule(models.Model):
    """Configurable rule-based threshold for escalating attack logs into incidents."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=120, unique=True)
    attack_type = models.CharField(max_length=32, choices=AttackType.choices)
    threshold_count = models.PositiveIntegerField(default=5)
    window_seconds = models.PositiveIntegerField(default=60)
    severity = models.CharField(max_length=16, choices=Severity.choices, default=Severity.MEDIUM)
    is_enabled = models.BooleanField(default=True)
    cooldown_seconds = models.PositiveIntegerField(default=300)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="created_rules",
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ("name",)

    def __str__(self) -> str:
        return f"{self.name} [{self.attack_type} >= {self.threshold_count}/{self.window_seconds}s]"
