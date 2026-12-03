from urllib.parse import parse_qs

from channels.db import database_sync_to_async
from channels.generic.websocket import AsyncJsonWebsocketConsumer
from django.contrib.auth import get_user_model
from rest_framework_simplejwt.tokens import AccessToken

from apps.realtime.broadcaster import SOC_GROUP_NAME, user_group_name

User = get_user_model()


def _group_for_user(user) -> str:
    if user.is_soc_analyst:
        return SOC_GROUP_NAME
    return user_group_name(str(user.id))


@database_sync_to_async
def _authenticate_jwt(raw_token: str):
    try:
        token = AccessToken(raw_token)
        user_id = token.get("user_id")
        if not user_id:
            return None
        return User.objects.filter(id=user_id, is_active=True).first()
    except Exception:
        return None


class SOCStreamConsumer(AsyncJsonWebsocketConsumer):
    """Authenticated WebSocket consumer streaming live logs, incidents, metrics, and spikes."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.user = None
        self.group_name = None
        self.joined_group = False

    async def connect(self):
        query_string = self.scope.get("query_string", b"").decode("utf-8")
        params = parse_qs(query_string)
        raw_token = (params.get("token") or [None])[0]

        if raw_token:
            user = await _authenticate_jwt(raw_token)
            if user is None:
                await self.close(code=4001)
                return
            self.user = user
            self.group_name = _group_for_user(user)
            await self.accept()
            await self.channel_layer.group_add(self.group_name, self.channel_name)
            self.joined_group = True
            await self.send_json({"event": "connection.ready", "data": {"username": user.username}})
        else:
            # Allow first-frame JWT auth
            await self.accept()

    async def disconnect(self, close_code):
        if self.joined_group and self.group_name:
            await self.channel_layer.group_discard(self.group_name, self.channel_name)
            self.joined_group = False

    async def receive_json(self, content, **kwargs):
        msg_type = content.get("type")
        if msg_type == "auth" and not self.joined_group:
            raw_token = content.get("token", "")
            user = await _authenticate_jwt(raw_token)
            if user is None:
                await self.send_json({"event": "auth.error", "data": {"detail": "Invalid token"}})
                await self.close(code=4001)
                return
            self.user = user
            self.group_name = _group_for_user(user)
            await self.channel_layer.group_add(self.group_name, self.channel_name)
            self.joined_group = True
            await self.send_json({"event": "connection.ready", "data": {"username": user.username}})
        elif msg_type == "ping":
            await self.send_json({"event": "pong", "data": {}})

    async def soc_event(self, event):
        if not self.joined_group:
            return
        await self.send_json(
            {
                "event": event["event"],
                "data": event["data"],
            }
        )
