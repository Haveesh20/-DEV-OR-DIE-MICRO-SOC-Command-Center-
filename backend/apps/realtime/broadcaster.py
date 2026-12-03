import logging

from asgiref.sync import async_to_sync
from channels.layers import get_channel_layer

logger = logging.getLogger(__name__)

SOC_GROUP_NAME = "soc_events"


def user_group_name(user_id: str) -> str:
    return f"soc_user_{user_id}"


def broadcast_event(event_type: str, data: dict) -> None:
    """Broadcast a real-time SOC event to staff stream and, if user-owned, to that user's group."""
    channel_layer = get_channel_layer()
    if channel_layer is None:
        return

    envelope = {
        "type": "soc.event",
        "event": event_type,
        "data": data,
    }

    try:
        async_to_sync(channel_layer.group_send)(SOC_GROUP_NAME, envelope)
        target_uid = data.get("owner_user_id") or data.get("affected_user_id")
        if target_uid:
            async_to_sync(channel_layer.group_send)(user_group_name(str(target_uid)), envelope)
    except Exception as exc:
        logger.debug("Channel layer group_send failed: %s", exc)
