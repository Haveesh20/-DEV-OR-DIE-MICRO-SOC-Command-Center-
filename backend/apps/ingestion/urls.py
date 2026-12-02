from django.urls import path

from .views import LogIngestView, LogListView, SimulatorStateView

urlpatterns = [
    path("logs/ingest", LogIngestView.as_view(), name="logs-ingest"),
    path("logs/simulator-state", SimulatorStateView.as_view(), name="logs-simulator-state"),
    path("logs", LogListView.as_view(), name="logs-list"),
]
