import os

from django.core.asgi import get_asgi_application

env = os.getenv("DJANGO_ENV", "dev")
os.environ.setdefault("DJANGO_SETTINGS_MODULE", f"config.settings.{env}")

django_asgi_app = get_asgi_application()

# WebSocket routing will be expanded in Phase 4.
application = django_asgi_app
