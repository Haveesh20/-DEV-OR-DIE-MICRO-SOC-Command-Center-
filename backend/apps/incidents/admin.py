from django.contrib import admin

from .models import Incident, IncidentAuditLog


@admin.register(Incident)
class IncidentAdmin(admin.ModelAdmin):
    list_display = (
        "title",
        "attack_type",
        "severity",
        "status",
        "source_ip",
        "assigned_to",
        "detected_at",
    )
    list_filter = ("status", "severity", "attack_type")


@admin.register(IncidentAuditLog)
class IncidentAuditLogAdmin(admin.ModelAdmin):
    list_display = ("incident", "actor", "action", "created_at")
    list_filter = ("action",)
