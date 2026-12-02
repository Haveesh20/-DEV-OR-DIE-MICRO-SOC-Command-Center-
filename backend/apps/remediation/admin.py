from django.contrib import admin

from .models import RemediationPlaybook


@admin.register(RemediationPlaybook)
class RemediationPlaybookAdmin(admin.ModelAdmin):
    list_display = ("attack_type", "owasp_category", "mitre_technique", "updated_at")
