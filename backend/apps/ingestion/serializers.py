import uuid
from datetime import datetime, timezone

from rest_framework import serializers

from apps.detection.choices import AttackType, Severity


class GeoSerializer(serializers.Serializer):
    country = serializers.CharField(max_length=100)
    country_code = serializers.CharField(max_length=8)
    city = serializers.CharField(max_length=100)
    lat = serializers.FloatField()
    lng = serializers.FloatField()


class AttackLogEventSerializer(serializers.Serializer):
    event_id = serializers.UUIDField(required=False, default=uuid.uuid4)
    timestamp = serializers.DateTimeField(required=False, default=lambda: datetime.now(timezone.utc))
    source_ip = serializers.IPAddressField()
    target_endpoint = serializers.CharField(max_length=255)
    target_port = serializers.IntegerField(min_value=0, max_value=65535, default=443)
    attack_type = serializers.ChoiceField(choices=[c[0] for c in AttackType.choices if c[0] != "ANY"])
    severity = serializers.ChoiceField(choices=[c[0] for c in Severity.choices], default=Severity.MEDIUM)
    payload_snippet = serializers.CharField(max_length=2000, allow_blank=True, default="")
    http_method = serializers.CharField(max_length=16, default="GET")
    status_code = serializers.IntegerField(min_value=0, max_value=599, default=400)
    geo = GeoSerializer(required=False)

    def to_internal_value(self, data):
        validated = super().to_internal_value(data)
        validated["event_id"] = str(validated["event_id"])
        ts = validated["timestamp"]
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        validated["timestamp"] = ts.astimezone(timezone.utc).isoformat()
        return validated
