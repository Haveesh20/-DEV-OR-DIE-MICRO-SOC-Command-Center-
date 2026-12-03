import time
from functools import lru_cache

from django.conf import settings
from pymongo import ASCENDING, DESCENDING, MongoClient
from pymongo.collection import Collection

_indexes_ensured = False
_mongo_down_until = 0.0


@lru_cache(maxsize=1)
def get_mongo_client() -> MongoClient:
    """Return a shared PyMongo client."""
    return MongoClient(settings.MONGO_URI, serverSelectionTimeoutMS=500)


def get_attack_logs_collection() -> Collection:
    """Return the `attack_logs` MongoDB collection with required indexes."""
    global _indexes_ensured, _mongo_down_until
    now = time.monotonic()
    if now < _mongo_down_until:
        raise ConnectionError("MongoDB temporarily skipped (circuit breaker active)")

    client = get_mongo_client()
    db = client[settings.MONGO_DB]
    collection = db["attack_logs"]
    if not _indexes_ensured:
        try:
            collection.create_index([("timestamp", DESCENDING)])
            collection.create_index([("attack_type", ASCENDING), ("timestamp", DESCENDING)])
            collection.create_index([("source_ip", ASCENDING), ("timestamp", DESCENDING)])
            collection.create_index([("incident_id", ASCENDING)])
            collection.create_index([("system_id", ASCENDING), ("timestamp", DESCENDING)])
            collection.create_index([("owner_user_id", ASCENDING), ("timestamp", DESCENDING)])
            collection.create_index([("owner_username", ASCENDING), ("timestamp", DESCENDING)])
            _indexes_ensured = True
        except Exception as exc:
            _mongo_down_until = now + 30.0
            raise ConnectionError(f"MongoDB unreachable: {exc}") from exc
    return collection
