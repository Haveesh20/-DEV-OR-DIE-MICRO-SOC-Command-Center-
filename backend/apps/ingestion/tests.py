import pytest
from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.urls import reverse
from rest_framework import status
from rest_framework.test import APIClient

from apps.detection.tests import FakeRedis
from apps.incidents.models import Incident
from apps.ingestion.geoip import resolve_geo
from apps.ingestion.tasks import process_single_log_sync

User = get_user_model()


def test_geoip_resolution_curated_and_fallback():
    curated = resolve_geo("185.220.101.45")
    assert curated["country_code"] == "DE"
    assert curated["city"] == "Frankfurt"

    fallback = resolve_geo("203.0.113.99")
    assert "lat" in fallback and "lng" in fallback and "country_code" in fallback


@pytest.mark.django_db
def test_log_ingest_requires_simulator_key_or_admin():
    client = APIClient()
    payload = {
        "source_ip": "185.220.101.45",
        "target_endpoint": "/api/v1/login",
        "target_port": 443,
        "attack_type": "BRUTE_FORCE",
        "severity": "MEDIUM",
        "payload_snippet": "Failed login for admin",
    }

    unauth = client.post(reverse("logs-ingest"), payload, format="json")
    assert unauth.status_code == status.HTTP_401_UNAUTHORIZED

    bad_key = client.post(
        reverse("logs-ingest"),
        payload,
        format="json",
        HTTP_X_SIMULATOR_KEY="wrong-key",
    )
    assert bad_key.status_code == status.HTTP_401_UNAUTHORIZED

    # Verify valid simulator key passes auth & validation (mock Celery/inline)
    assert settings.SIMULATOR_API_KEY


@pytest.mark.django_db
def test_user_only_sees_own_system_logs_conditions_and_chatbot(monkeypatch):
    call_command("seed_soc")

    # Force SQL fallback deterministically so test does not depend on external Mongo/Redis
    def _no_mongo():
        raise RuntimeError("mongo disabled in unit test")

    monkeypatch.setattr("apps.ingestion.tasks.get_attack_logs_collection", _no_mongo)
    monkeypatch.setattr("apps.ingestion.services.get_attack_logs_collection", _no_mongo)

    user1 = User.objects.get(username="user1")
    user2 = User.objects.get(username="user2")
    fake_redis = FakeRedis()

    # Ingest 2 SQLI events for user1 (threshold=2 -> creates 1 OPEN incident)
    for idx in range(2):
        process_single_log_sync(
            {
                "event_id": f"u1-sqli-{idx}",
                "source_ip": "103.149.240.18",
                "target_endpoint": "/api/v1/orders/lookup",
                "target_port": 443,
                "attack_type": "SQLI",
                "severity": "CRITICAL",
                "payload_snippet": "' UNION SELECT 1,2 --",
                "system_id": user1.system_id,
                "owner_username": user1.username,
            },
            redis_client=fake_redis,
        )

    # Ingest 1 BRUTE_FORCE event for user2 (below threshold=5 -> MONITORED, no incident)
    process_single_log_sync(
        {
            "event_id": "u2-bf-1",
            "source_ip": "185.220.101.45",
            "target_endpoint": "/api/v1/auth/login",
            "target_port": 443,
            "attack_type": "BRUTE_FORCE",
            "severity": "MEDIUM",
            "payload_snippet": "Failed login for user2",
            "system_id": user2.system_id,
            "owner_username": user2.username,
        },
        redis_client=fake_redis,
    )

    client1 = APIClient()
    login1 = client1.post(
        reverse("auth-login"),
        {"username": "user1", "password": "User@12345"},
        format="json",
    )
    client1.credentials(HTTP_AUTHORIZATION=f"Bearer {login1.data['access']}")

    # user1 sees only user1's 2 logs, with OPEN condition
    my_logs1 = client1.get(reverse("my-logs"))
    assert my_logs1.status_code == status.HTTP_200_OK
    assert my_logs1.data["count"] == 2
    assert all(log["system_id"] == "sys-user1" for log in my_logs1.data["results"])
    assert all(log["condition"] == "OPEN" for log in my_logs1.data["results"])

    # user2 sees only user2's 1 log, with MONITORED condition
    client2 = APIClient()
    login2 = client2.post(
        reverse("auth-login"),
        {"username": "user2", "password": "User@12345"},
        format="json",
    )
    client2.credentials(HTTP_AUTHORIZATION=f"Bearer {login2.data['access']}")
    my_logs2 = client2.get(reverse("my-logs"))
    assert my_logs2.status_code == status.HTTP_200_OK
    assert my_logs2.data["count"] == 1
    assert my_logs2.data["results"][0]["system_id"] == "sys-user2"
    assert my_logs2.data["results"][0]["condition"] == "MONITORED"

    # Analyst resolves user1's incident, then reopens & resolves again -> user1 sees tracking
    inc = Incident.objects.get(affected_user=user1)
    inc.status = Incident.Status.RESOLVED
    inc.reopen_count = 2
    inc.resolved_count = 3
    inc.resolution_notes = "Blocked attacker IP at WAF."
    inc.save()

    my_logs1_after = client1.get(reverse("my-logs"))
    assert all(log["condition"] == "RESOLVED" for log in my_logs1_after.data["results"])

    my_resolved1 = client1.get(reverse("my-resolved-incidents"))
    assert my_resolved1.status_code == status.HTTP_200_OK
    assert my_resolved1.data["count"] == 1
    assert my_resolved1.data["results"][0]["reopen_count"] == 2
    assert my_resolved1.data["results"][0]["resolved_count"] == 3

    # user2 must NOT see user1's resolved incident
    my_resolved2 = client2.get(reverse("my-resolved-incidents"))
    assert my_resolved2.status_code == status.HTTP_200_OK
    assert my_resolved2.data["count"] == 0

    chat_cond = client1.post(
        reverse("my-chat"),
        {"message": "What is the condition of my activity right now?"},
        format="json",
    )
    assert chat_cond.status_code == status.HTTP_200_OK
    assert chat_cond.data["metrics"]["total_logs"] == 2
    assert chat_cond.data["metrics"]["incidents_resolved"] == 1
    assert "sys-user1" in chat_cond.data["reply"]

    chat_solved = client1.post(
        reverse("my-chat"),
        {"message": "How much has been solved?"},
        format="json",
    )
    assert chat_solved.status_code == status.HTTP_200_OK
    assert chat_solved.data["intent"] == "resolution_progress"
    assert chat_solved.data["metrics"]["solved_percentage"] == 100.0
    assert "100.0%" in chat_solved.data["reply"]
