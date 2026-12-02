from functools import lru_cache

from django.conf import settings
from pymongo import ASCENDING, DESCENDING, MongoClient
from pymongo.collection import Collection

_indexes_ensured = False


@lru_cache(maxsize=1)
def get_mongo_client() -> MongoClient:
    """Return a shared PyMongo client."""
    return MongoClient(settings.MONGO_URI, serverSelectionTimeoutMS=3000)


def get_attack_logs_collection() -> Collection:
    """Return the `attack_logs` MongoDB collection with required indexes."""
    global _indexes_ensured
    client = get_mongo_client()
    db = client[settings.MONGO_DB]
    collection = db["attack_logs"]
    if not _indexes_ensured:
        try:
            collection.create_index([("timestamp", DESCENDING)])
            collection.create_index([("attack_type", ASCENDING), ("timestamp", DESCENDING)])
            collection.create_index([("source_ip", ASCENDING), ("timestamp", DESCENDING)])
            collection.create_index([("incident_id", ASCENDING)])
            _indexes_ensured = True
        except Exception:
            # Index creation may fail if Mongo is temporarily unavailable during startup
            pass
    return collection
