from rest_framework import serializers

from apps.detection.choices import AttackType
from apps.detection.models import DetectionRule


class DetectionRuleSerializer(serializers.ModelSerializer):
    created_by_username = serializers.CharField(source="created_by.username", read_only=True)

    class Meta:
        model = DetectionRule
        fields = (
            "id",
            "name",
            "attack_type",
            "threshold_count",
            "window_seconds",
            "severity",
            "is_enabled",
            "cooldown_seconds",
            "created_by",
            "created_by_username",
            "created_at",
            "updated_at",
        )
        read_only_fields = ("id", "created_by", "created_by_username", "created_at", "updated_at")


class SimulatorModeSerializer(serializers.Serializer):
    mode = serializers.ChoiceField(choices=["idle", "normal", "spike", "custom_attack"])
    attack_type = serializers.ChoiceField(
        choices=[c[0] for c in AttackType.choices if c[0] not in ("ANY", "ANOMALY_SPIKE")],
        required=False,
        allow_null=True,
    )
    trigger_burst = serializers.BooleanField(required=False, default=False)
