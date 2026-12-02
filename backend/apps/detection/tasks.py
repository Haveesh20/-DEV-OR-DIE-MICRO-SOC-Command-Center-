from celery import shared_task

from apps.detection.anomaly import evaluate_anomaly_spike


@shared_task(name="apps.detection.tasks.check_anomaly_spike_task")
def check_anomaly_spike_task() -> dict | None:
    """Periodic task evaluating rolling 1-minute attack rates for volumetric spikes."""
    return evaluate_anomaly_spike()
