from bson import ObjectId
from rest_framework import serializers

from apps.incidents.models import Incident, IncidentAuditLog
from apps.ingestion.models import AttackLogRecord
from apps.ingestion.mongo import get_attack_logs_collection
from apps.remediation.models import RemediationPlaybook


class RemediationPlaybookSerializer(serializers.ModelSerializer):
    class Meta:
        model = RemediationPlaybook
        fields = (
            "id",
            "attack_type",
            "owasp_category",
            "mitre_technique",
            "summary",
            "immediate_steps",
            "long_term_fixes",
        )


class IncidentAuditLogSerializer(serializers.ModelSerializer):
    actor_username = serializers.CharField(source="actor.username", read_only=True, default="system")

    class Meta:
        model = IncidentAuditLog
        fields = ("id", "actor", "actor_username", "action", "details", "created_at")


class IncidentListSerializer(serializers.ModelSerializer):
    assigned_to_username = serializers.CharField(
        source="assigned_to.username", read_only=True, default=None
    )
    affected_user_username = serializers.CharField(
        source="affected_user.username", read_only=True, default=None
    )
    rule_name = serializers.CharField(source="rule.name", read_only=True, default=None)

    class Meta:
        model = Incident
        fields = (
            "id",
            "title",
            "description",
            "attack_type",
            "severity",
            "status",
            "source_ip",
            "system_id",
            "affected_user",
            "affected_user_username",
            "rule",
            "rule_name",
            "assigned_to",
            "assigned_to_username",
            "event_count",
            "detected_at",
            "acknowledged_at",
            "resolved_at",
        )


class IncidentDetailSerializer(IncidentListSerializer):
    remediation = RemediationPlaybookSerializer(read_only=True)
    audit_logs = IncidentAuditLogSerializer(many=True, read_only=True)
    correlated_logs = serializers.SerializerMethodField()

    class Meta(IncidentListSerializer.Meta):
        fields = IncidentListSerializer.Meta.fields + (
            "sample_log_ids",
            "resolution_notes",
            "remediation",
            "audit_logs",
            "correlated_logs",
        )

    def get_correlated_logs(self, obj: Incident) -> list[dict]:
        try:
            col = get_attack_logs_collection()
            object_ids = []
            for raw_id in obj.sample_log_ids or []:
                try:
                    object_ids.append(ObjectId(raw_id))
                except Exception:
                    continue

            query = {"$or": [{"incident_id": str(obj.id)}]}
            if object_ids:
                query["$or"].append({"_id": {"$in": object_ids}})

            cursor = col.find(query).sort("timestamp", -1).limit(25)
            logs = []
            for doc in cursor:
                ts = doc.get("timestamp")
                logs.append(
                    {
                        "id": str(doc.get("_id", "")),
                        "event_id": doc.get("event_id"),
                        "timestamp": ts.isoformat() if hasattr(ts, "isoformat") else str(ts),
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
                    }
                )
            return logs
        except Exception:
            recs = AttackLogRecord.objects.filter(incident_id=str(obj.id)).order_by("-timestamp")[
                :25
            ]
            return [rec.to_dict() for rec in recs]


class IncidentUpdateSerializer(serializers.Serializer):
    status = serializers.ChoiceField(choices=Incident.Status.choices, required=False)
    assigned_to = serializers.UUIDField(required=False, allow_null=True)
    resolution_notes = serializers.CharField(required=False, allow_blank=True)
    comment = serializers.CharField(required=False, allow_blank=False, max_length=1000)
