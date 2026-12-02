from celery import shared_task

from apps.analytics.services import compute_summary_metrics
from apps.realtime.broadcaster import broadcast_event


@shared_task(name="apps.analytics.tasks.broadcast_metrics_tick_task")
def broadcast_metrics_tick_task() -> dict:
    """Periodic task broadcasting cached KPI summary over WebSockets."""
    summary = compute_summary_metrics(use_cache=False)
    broadcast_event("metrics.tick", summary)
    return summary
