import pytest
from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.urls import reverse
from rest_framework import status
from rest_framework.test import APIClient

from apps.detection.models import DetectionRule
from apps.incidents.models import Incident
from apps.remediation.models import RemediationPlaybook

User = get_user_model()


def _auth_client(username: str, password: str) -> APIClient:
    client = APIClient()
    res = client.post(
        reverse("auth-login"),
        {"username": username, "password": password},
        format="json",
    )
    client.credentials(HTTP_AUTHORIZATION=f"Bearer {res.data['access']}")
    return client


@pytest.mark.django_db
def test_incident_claim_transition_and_rbac():
    call_command("seed_soc")
    analyst1 = User.objects.get(username="analyst1")
    analyst2 = User.objects.get(username="analyst2")
    rule = DetectionRule.objects.get(attack_type="SQLI")
    playbook = RemediationPlaybook.objects.get(attack_type="SQLI")

    incident = Incident.objects.create(
        title="SQL Injection Burst from 103.149.240.18",
        attack_type="SQLI",
        severity="CRITICAL",
        source_ip="103.149.240.18",
        rule=rule,
        remediation=playbook,
    )

    client = _auth_client("analyst1", "Analyst@12345")

    # Analyst cannot assign incident to another analyst
    forbidden = client.patch(
        reverse("incidents-detail", args=[incident.id]),
        {"assigned_to": str(analyst2.id)},
        format="json",
    )
    assert forbidden.status_code == status.HTTP_403_FORBIDDEN

    # Analyst claims incident for self -> auto transitions to IN_PROGRESS
    claim = client.patch(
        reverse("incidents-detail", args=[incident.id]),
        {"assigned_to": str(analyst1.id)},
        format="json",
    )
    assert claim.status_code == status.HTTP_200_OK
    assert claim.data["status"] == "IN_PROGRESS"
    assert claim.data["assigned_to_username"] == "analyst1"
    assert claim.data["remediation"]["owasp_category"].startswith("A03:2021")

    # Analyst resolves incident with notes
    resolve = client.patch(
        reverse("incidents-detail", args=[incident.id]),
        {"status": "RESOLVED", "resolution_notes": "Blocked IP at WAF and patched query."},
        format="json",
    )
    assert resolve.status_code == status.HTTP_200_OK
    assert resolve.data["status"] == "RESOLVED"
    assert resolve.data["resolved_at"] is not None
    assert len(resolve.data["audit_logs"]) >= 2

    # Analytics summary reflects resolved incident
    summary = client.get(reverse("analytics-summary"))
    assert summary.status_code == status.HTTP_200_OK
    assert summary.data["resolved_incidents"] == 1
    assert summary.data["active_incidents"] == 0
