import os

from .base import *  # noqa: F403

DEBUG = True

# Allow seamless local development & pytest execution without Docker Postgres/Celery
if USE_SQLITE or (  # noqa: F405
    os.getenv("USE_SQLITE", "True").lower() == "true" and not os.getenv("POSTGRES_HOST")
):
    DATABASES = {
        "default": {
            "ENGINE": "django.db.backends.sqlite3",
            "NAME": BASE_DIR / "db.sqlite3",  # noqa: F405
        }
    }
    CELERY_TASK_ALWAYS_EAGER = os.getenv("CELERY_TASK_ALWAYS_EAGER", "True").lower() == "true"
