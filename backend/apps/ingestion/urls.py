from django.urls import path

from .views import (
    LogIngestView,
    LogListView,
    SimulatorStateView,
    UserActivityChatView,
    UserMyLogsView,
    UserMyResolvedIncidentsView,
    UserMySimulateView,
    UserMySummaryView,
)

urlpatterns = [
    path("logs/ingest", LogIngestView.as_view(), name="logs-ingest"),
    path("logs/simulator-state", SimulatorStateView.as_view(), name="logs-simulator-state"),
    path("logs", LogListView.as_view(), name="logs-list"),
    path("my/logs", UserMyLogsView.as_view(), name="my-logs"),
    path("my/summary", UserMySummaryView.as_view(), name="my-summary"),
    path(
        "my/resolved-incidents",
        UserMyResolvedIncidentsView.as_view(),
        name="my-resolved-incidents",
    ),
    path("my/chat", UserActivityChatView.as_view(), name="my-chat"),
    path("my/simulate", UserMySimulateView.as_view(), name="my-simulate"),
]
