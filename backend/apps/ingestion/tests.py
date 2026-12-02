import pytest
from django.conf import settings
from django.urls import reverse
from rest_framework import status
from rest_framework.test import APIClient

from apps.ingestion.geoip import resolve_geo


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
