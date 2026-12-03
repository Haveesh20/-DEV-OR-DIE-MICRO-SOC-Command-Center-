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


@pytest.mark.django_db
def test_resolved_archive_and_multiple_reopen_tracking():
    call_command("seed_soc")
    rule = DetectionRule.objects.get(attack_type="BRUTE_FORCE")
    playbook = RemediationPlaybook.objects.get(attack_type="BRUTE_FORCE")

    incident = Incident.objects.create(
        title="Brute Force from 185.220.101.45",
        attack_type="BRUTE_FORCE",
        severity="HIGH",
        source_ip="185.220.101.45",
        rule=rule,
        remediation=playbook,
    )

    analyst = _auth_client("analyst1", "Analyst@12345")
    admin = _auth_client("admin", "Admin@12345")
    analyst_user = User.objects.get(username="analyst1")

    # Initial claim & resolve
    analyst.patch(
        reverse("incidents-detail", args=[incident.id]),
        {
            "assigned_to": str(analyst_user.id),
            "status": "RESOLVED",
            "resolution_notes": "Initial block applied.",
        },
        format="json",
    )

    # Active queue excludes resolved, while resolved list includes it
    active_list = analyst.get(reverse("incidents-list"), {"exclude_status": "RESOLVED"})
    assert active_list.data["count"] == 0
    resolved_list = analyst.get(reverse("incidents-list"), {"status": "RESOLVED"})
    assert resolved_list.data["count"] == 1
    assert resolved_list.data["results"][0]["reopen_count"] == 0
    assert resolved_list.data["results"][0]["resolved_count"] == 1

    # Reopen and re-resolve 3 times
    for idx in range(1, 4):
        reopen_res = admin.patch(
            reverse("incidents-detail", args=[incident.id]),
            {"status": "IN_PROGRESS"},
            format="json",
        )
        assert reopen_res.status_code == status.HTTP_200_OK
        assert reopen_res.data["reopen_count"] == idx

        reresolve_res = analyst.patch(
            reverse("incidents-detail", args=[incident.id]),
            {"status": "RESOLVED", "resolution_notes": f"Verified fix pass #{idx + 1}."},
            format="json",
        )
        assert reresolve_res.status_code == status.HTTP_200_OK

    final_resolved = analyst.get(
        reverse("incidents-list"), {"status": "RESOLVED", "reopened_only": "true"}
    )
    assert final_resolved.status_code == status.HTTP_200_OK
    assert final_resolved.data["count"] == 1
    item = final_resolved.data["results"][0]
    assert item["reopen_count"] == 3
    assert item["resolved_count"] == 4
    assert item["resolved_by_username"] == "analyst1"
    assert item["reopened_by_username"] == "admin"
    assert item["last_reopened_at"] is not None
    assert item["resolution_notes"] == "Verified fix pass #4."
    reopened_events = [a for a in item["audit_logs"] if a["action"] == "REOPENED"]
    assert len(reopened_events) == 3
    assert [e["details"]["reopen_count"] for e in reopened_events] == [1, 2, 3]
