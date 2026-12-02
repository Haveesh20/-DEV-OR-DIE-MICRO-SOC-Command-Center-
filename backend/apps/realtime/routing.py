from django.urls import path

from .consumers import SOCStreamConsumer

websocket_urlpatterns = [
    path("ws/soc/", SOCStreamConsumer.as_asgi()),
]
