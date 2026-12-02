from datetime import datetime, timedelta, timezone

import pytest
from django.core.management import call_command

from apps.detection.anomaly import evaluate_anomaly_spike
from apps.detection.engine import evaluate_log_for_incidents
from apps.incidents.models import Incident


class FakePipeline:
    def __init__(self, redis):
        self.redis = redis
        self.ops = []

    def incr(self, key):
        self.ops.append(("incr", key))
        return self

    def expire(self, key, ttl):
        self.ops.append(("expire", key, ttl))
        return self

    def zadd(self, key, mapping):
        self.ops.append(("zadd", key, mapping))
        return self

    def zremrangebyscore(self, key, min_score, max_score):
        self.ops.append(("zremrangebyscore", key, min_score, max_score))
        return self

    def zcard(self, key):
        self.ops.append(("zcard", key))
        return self

    def execute(self):
        results = []
        for op in self.ops:
            kind = op[0]
            if kind == "incr":
                results.append(self.redis.incr(op[1]))
            elif kind == "expire":
                results.append(True)
            elif kind == "zadd":
                key, mapping = op[1], op[2]
                zset = self.redis.zsets.setdefault(key, {})
                zset.update(mapping)
                results.append(len(mapping))
            elif kind == "zremrangebyscore":
                key, _, max_s = op[1], op[2], float(op[3])
                zset = self.redis.zsets.get(key, {})
                removed = [m for m, s in zset.items() if s <= max_s]
                for m in removed:
                    del zset[m]
                results.append(len(removed))
            elif kind == "zcard":
                results.append(len(self.redis.zsets.get(op[1], {})))
        self.ops.clear()
        return results


class FakeRedis:
    def __init__(self):
        self.kv: dict[str, str] = {}
        self.zsets: dict[str, dict[str, float]] = {}

    def pipeline(self):
        return FakePipeline(self)

    def incr(self, key: str) -> int:
        val = int(self.kv.get(key, 0)) + 1
        self.kv[key] = str(val)
        return val

    def get(self, key: str):
        return self.kv.get(key)

    def mget(self, keys: list[str]):
        return [self.kv.get(k) for k in keys]

    def setex(self, key: str, ttl: int, value: str):
        self.kv[key] = str(value)
        return True

    def delete(self, key: str):
        self.kv.pop(key, None)


@pytest.mark.django_db
def test_brute_force_escalation_and_cooldown_deduplication():
    call_command("seed_soc")
    fake_redis = FakeRedis()
    source_ip = "185.220.101.45"

    # First 4 events should not trigger incident (threshold=5)
    for i in range(4):
        inc = evaluate_log_for_incidents(
            {"attack_type": "BRUTE_FORCE", "source_ip": source_ip, "event_id": f"ev-{i}"},
            log_id=f"mongo-{i}",
            redis_client=fake_redis,
        )
        assert inc is None

    # 5th event triggers incident
    inc5 = evaluate_log_for_incidents(
        {"attack_type": "BRUTE_FORCE", "source_ip": source_ip, "event_id": "ev-5"},
        log_id="mongo-5",
        redis_client=fake_redis,
    )
    assert inc5 is not None
    assert inc5.severity == "HIGH"
    assert inc5.event_count == 5
    assert Incident.objects.count() == 1

    # 6th event within cooldown deduplicates into existing incident
    inc6 = evaluate_log_for_incidents(
        {"attack_type": "BRUTE_FORCE", "source_ip": source_ip, "event_id": "ev-6"},
        log_id="mongo-6",
        redis_client=fake_redis,
    )
    assert inc6 is not None
    assert inc6.id == inc5.id
    assert inc6.event_count == 6
    assert Incident.objects.count() == 1


@pytest.mark.django_db
def test_port_scan_distinct_ports_rule():
    call_command("seed_soc")
    fake_redis = FakeRedis()
    source_ip = "45.155.205.91"

    # Repeated probes on the SAME port should not trigger distinct port scan threshold (10)
    for i in range(12):
        inc = evaluate_log_for_incidents(
            {"attack_type": "PORT_SCAN", "source_ip": source_ip, "target_port": 22, "event_id": f"same-{i}"},
            log_id=f"m-same-{i}",
            redis_client=fake_redis,
        )
        assert inc is None

    # Probes on 9 additional distinct ports -> total 10 distinct ports -> triggers incident
    triggered = None
    for port in range(100, 109):
        triggered = evaluate_log_for_incidents(
            {"attack_type": "PORT_SCAN", "source_ip": source_ip, "target_port": port, "event_id": f"p-{port}"},
            log_id=f"m-p-{port}",
            redis_client=fake_redis,
        )
    assert triggered is not None
    assert triggered.attack_type == "PORT_SCAN"


@pytest.mark.django_db
def test_anomaly_spike_detection_triggers_above_baseline():
    call_command("seed_soc")
    fake_redis = FakeRedis()
    now = datetime(2026, 12, 2, 15, 30, tzinfo=timezone.utc)

    # Seed steady baseline of ~5 events/min
    for i in range(1, 30):
        k = f"rate:minute:{(now - timedelta(minutes=i)).strftime('%Y%m%d%H%M')}"
        fake_redis.kv[k] = "5"

    # Below floor (10/min) -> no spike
    fake_redis.kv[f"rate:minute:{now.strftime('%Y%m%d%H%M')}"] = "10"
    assert evaluate_anomaly_spike(redis_client=fake_redis, now=now) is None

    # Spike to 75/min -> triggers anomaly spike & creates ANOMALY_SPIKE incident
    fake_redis.kv[f"rate:minute:{now.strftime('%Y%m%d%H%M')}"] = "75"
    spike = evaluate_anomaly_spike(redis_client=fake_redis, now=now)
    assert spike is not None
    assert spike["current_rate"] == 75
    assert Incident.objects.filter(attack_type="ANOMALY_SPIKE").exists()
