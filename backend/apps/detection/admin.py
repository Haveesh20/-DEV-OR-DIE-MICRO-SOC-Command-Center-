from django.contrib import admin

from .models import DetectionRule


@admin.register(DetectionRule)
class DetectionRuleAdmin(admin.ModelAdmin):
    list_display = (
        "name",
        "attack_type",
        "threshold_count",
        "window_seconds",
        "severity",
        "is_enabled",
    )
    list_filter = ("attack_type", "severity", "is_enabled")
