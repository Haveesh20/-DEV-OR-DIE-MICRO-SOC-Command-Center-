import logging

from asgiref.sync import async_to_sync
from channels.layers import get_channel_layer

logger = logging.getLogger(__name__)

SOC_GROUP_NAME = "soc_events"


def broadcast_event(event_type: str, data: dict) -> None:
    """Broadcast a real-time SOC event envelope to all connected WebSocket clients."""
    channel_layer = get_channel_layer()
    if channel_layer is None:
        return

    try:
        async_to_sync(channel_layer.group_send)(
            SOC_GROUP_NAME,
            {
                "type": "soc.event",
                "event": event_type,
                "data": data,
            },
        )
    except Exception as exc:
        logger.debug("Channel layer group_send failed: %s", exc)
