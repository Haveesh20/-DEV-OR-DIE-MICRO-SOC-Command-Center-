import uuid

from django.db import models

from apps.detection.choices import AttackType


class RemediationPlaybook(models.Model):
    """OWASP Top 10 and MITRE ATT&CK aligned remediation guidance per attack type."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    attack_type = models.CharField(max_length=32, choices=AttackType.choices, unique=True)
    owasp_category = models.CharField(max_length=120)
    mitre_technique = models.CharField(max_length=120)
    summary = models.TextField()
    immediate_steps = models.JSONField(default=list)
    long_term_fixes = models.JSONField(default=list)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ("attack_type",)

    def __str__(self) -> str:
        return f"{self.attack_type} ({self.owasp_category})"
