import pytest
from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.urls import reverse
from rest_framework import status
from rest_framework.test import APIClient

from apps.detection.models import DetectionRule
from apps.incidents.models import Incident, IncidentAuditLog
from apps.remediation.models import RemediationPlaybook

User = get_user_model()


@pytest.mark.django_db
def test_health_check_endpoint():
    client = APIClient()
    response = client.get(reverse("health-check"))
    assert response.status_code == status.HTTP_200_OK
    assert response.json()["status"] == "ok"


@pytest.mark.django_db
def test_seed_soc_command_is_idempotent():
    call_command("seed_soc")
    call_command("seed_soc")

    assert User.objects.filter(role=User.Role.ADMIN).count() == 1
    assert User.objects.filter(role=User.Role.ANALYST).count() == 2
    assert User.objects.filter(role=User.Role.USER).count() == 2
    assert RemediationPlaybook.objects.count() == 5
    assert DetectionRule.objects.count() == 4


@pytest.mark.django_db
def test_login_with_username_and_email():
    call_command("seed_soc")
    client = APIClient()

    res_username = client.post(
        reverse("auth-login"),
        {"username": "analyst1", "password": "Analyst@12345"},
        format="json",
    )
    assert res_username.status_code == status.HTTP_200_OK
    assert "access" in res_username.data
    assert res_username.data["user"]["role"] == User.Role.ANALYST

    res_email = client.post(
        reverse("auth-login"),
        {"username": "admin@socsentinel.local", "password": "Admin@12345"},
        format="json",
    )
    assert res_email.status_code == status.HTTP_200_OK
    assert res_email.data["user"]["role"] == User.Role.ADMIN


@pytest.mark.django_db
def test_rbac_admin_endpoints_block_analysts():
    call_command("seed_soc")
    client = APIClient()

    # Unauthenticated -> 401
    unauth = client.get(reverse("admin-users-list"))
    assert unauth.status_code == status.HTTP_401_UNAUTHORIZED

    # Analyst -> 403
    analyst_login = client.post(
        reverse("auth-login"),
        {"username": "analyst1", "password": "Analyst@12345"},
        format="json",
    )
    client.credentials(HTTP_AUTHORIZATION=f"Bearer {analyst_login.data['access']}")
    me_res = client.get(reverse("auth-me"))
    assert me_res.status_code == status.HTTP_200_OK
    assert me_res.data["role"] == User.Role.ANALYST

    forbidden = client.get(reverse("admin-users-list"))
    assert forbidden.status_code == status.HTTP_403_FORBIDDEN

    # Admin -> 200 & can create new analyst
    admin_login = client.post(
        reverse("auth-login"),
        {"username": "admin", "password": "Admin@12345"},
        format="json",
    )
    client.credentials(HTTP_AUTHORIZATION=f"Bearer {admin_login.data['access']}")
    list_res = client.get(reverse("admin-users-list"))
    assert list_res.status_code == status.HTTP_200_OK

    create_res = client.post(
        reverse("admin-users-list"),
        {
            "username": "analyst3",
            "email": "analyst3@socsentinel.local",
            "password": "StrongPassword123!",
            "role": User.Role.ANALYST,
        },
        format="json",
    )
    assert create_res.status_code == status.HTTP_201_CREATED
    assert User.objects.filter(username="analyst3").exists()


@pytest.mark.django_db
def test_incident_and_audit_log_creation():
    call_command("seed_soc")
    rule = DetectionRule.objects.get(attack_type="BRUTE_FORCE")
    playbook = RemediationPlaybook.objects.get(attack_type="BRUTE_FORCE")
    analyst = User.objects.get(username="analyst1")

    incident = Incident.objects.create(
        title="Brute force detected from 185.220.101.45",
        attack_type="BRUTE_FORCE",
        severity="HIGH",
        source_ip="185.220.101.45",
        rule=rule,
        assigned_to=analyst,
        remediation=playbook,
    )
    audit = IncidentAuditLog.objects.create(
        incident=incident,
        actor=analyst,
        action=IncidentAuditLog.Action.CREATED,
        details={"event_count": 5},
    )
    assert incident.audit_logs.count() == 1
    assert audit.incident == incident


@pytest.mark.django_db
def test_register_for_admin_analyst_and_user_roles():
    client = APIClient()

    # Register as USER (auto system_id)
    res_user = client.post(
        reverse("auth-register"),
        {
            "username": "rohan",
            "email": "rohan@socsentinel.local",
            "password": "UserPass123!",
            "role": User.Role.USER,
        },
        format="json",
    )
    assert res_user.status_code == status.HTTP_201_CREATED
    assert res_user.data["user"]["role"] == User.Role.USER
    assert res_user.data["user"]["system_id"] == "sys-rohan"
    assert "access" in res_user.data

    # Register as ANALYST
    res_analyst = client.post(
        reverse("auth-register"),
        {
            "username": "new_analyst",
            "email": "new_analyst@socsentinel.local",
            "password": "AnalystPass123!",
            "role": User.Role.ANALYST,
        },
        format="json",
    )
    assert res_analyst.status_code == status.HTTP_201_CREATED
    assert res_analyst.data["user"]["role"] == User.Role.ANALYST

    # Register as ADMIN
    res_admin = client.post(
        reverse("auth-register"),
        {
            "username": "new_admin",
            "email": "new_admin@socsentinel.local",
            "password": "AdminPass123!",
            "role": User.Role.ADMIN,
        },
        format="json",
    )
    assert res_admin.status_code == status.HTTP_201_CREATED
    assert res_admin.data["user"]["role"] == User.Role.ADMIN

    # Duplicate username rejected
    dup = client.post(
        reverse("auth-register"),
        {
            "username": "rohan",
            "email": "rohan2@socsentinel.local",
            "password": "UserPass123!",
            "role": User.Role.USER,
        },
        format="json",
    )
    assert dup.status_code == status.HTTP_400_BAD_REQUEST


@pytest.mark.django_db
def test_login_role_check_and_end_user_rbac_isolation():
    call_command("seed_soc")
    client = APIClient()

    # Mismatched expected role fails cleanly
    mismatch = client.post(
        reverse("auth-login"),
        {"username": "user1", "password": "User@12345", "role": User.Role.ADMIN},
        format="json",
    )
    assert mismatch.status_code == status.HTTP_401_UNAUTHORIZED

    # Matching role succeeds
    user_login = client.post(
        reverse("auth-login"),
        {"username": "user1", "password": "User@12345", "role": User.Role.USER},
        format="json",
    )
    assert user_login.status_code == status.HTTP_200_OK
    assert user_login.data["user"]["role"] == User.Role.USER

    client.credentials(HTTP_AUTHORIZATION=f"Bearer {user_login.data['access']}")

    # End user cannot access global SOC logs, incidents, analytics, or admin endpoints
    assert client.get(reverse("logs-list")).status_code == status.HTTP_403_FORBIDDEN
    assert client.get(reverse("incidents-list")).status_code == status.HTTP_403_FORBIDDEN
    assert client.get(reverse("analytics-summary")).status_code == status.HTTP_403_FORBIDDEN
    assert client.get(reverse("admin-users-list")).status_code == status.HTTP_403_FORBIDDEN
    assert client.get(reverse("admin-rules-list")).status_code == status.HTTP_403_FORBIDDEN
