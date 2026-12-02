import hashlib

CURATED_GEO_IP_MAP: dict[str, dict] = {
    "185.220.101.45": {
        "country": "Germany",
        "country_code": "DE",
        "city": "Frankfurt",
        "lat": 50.1109,
        "lng": 8.6821,
    },
    "45.155.205.91": {
        "country": "Russia",
        "country_code": "RU",
        "city": "Moscow",
        "lat": 55.7558,
        "lng": 37.6173,
    },
    "103.149.240.18": {
        "country": "China",
        "country_code": "CN",
        "city": "Beijing",
        "lat": 39.9042,
        "lng": 116.4074,
    },
    "198.51.100.77": {
        "country": "United States",
        "country_code": "US",
        "city": "Ashburn",
        "lat": 39.0438,
        "lng": -77.4874,
    },
    "177.54.144.22": {
        "country": "Brazil",
        "country_code": "BR",
        "city": "Sao Paulo",
        "lat": -23.5505,
        "lng": -46.6333,
    },
    "196.201.214.63": {
        "country": "Nigeria",
        "country_code": "NG",
        "city": "Lagos",
        "lat": 6.5244,
        "lng": 3.3792,
    },
    "14.139.82.110": {
        "country": "India",
        "country_code": "IN",
        "city": "Mumbai",
        "lat": 19.076,
        "lng": 72.8777,
    },
    "211.234.109.14": {
        "country": "South Korea",
        "country_code": "KR",
        "city": "Seoul",
        "lat": 37.5665,
        "lng": 126.978,
    },
    "51.158.112.38": {
        "country": "France",
        "country_code": "FR",
        "city": "Paris",
        "lat": 48.8566,
        "lng": 2.3522,
    },
    "203.0.113.54": {
        "country": "Australia",
        "country_code": "AU",
        "city": "Sydney",
        "lat": -33.8688,
        "lng": 151.2093,
    },
    "185.107.56.132": {
        "country": "Netherlands",
        "country_code": "NL",
        "city": "Amsterdam",
        "lat": 52.3676,
        "lng": 4.9041,
    },
    "190.104.244.8": {
        "country": "Argentina",
        "country_code": "AR",
        "city": "Buenos Aires",
        "lat": -34.6037,
        "lng": -58.3816,
    },
}

FALLBACK_LOCATIONS = list(CURATED_GEO_IP_MAP.values())


def resolve_geo(source_ip: str, provided_geo: dict | None = None) -> dict:
    """Return GeoIP metadata for an IP, preserving valid provided coordinates."""
    if provided_geo and all(
        k in provided_geo for k in ("country", "country_code", "city", "lat", "lng")
    ):
        return {
            "country": str(provided_geo["country"]),
            "country_code": str(provided_geo["country_code"]),
            "city": str(provided_geo["city"]),
            "lat": float(provided_geo["lat"]),
            "lng": float(provided_geo["lng"]),
        }

    if source_ip in CURATED_GEO_IP_MAP:
        return dict(CURATED_GEO_IP_MAP[source_ip])

    digest = hashlib.sha256(source_ip.encode("utf-8")).digest()
    idx = int.from_bytes(digest[:2], "big") % len(FALLBACK_LOCATIONS)
    return dict(FALLBACK_LOCATIONS[idx])
