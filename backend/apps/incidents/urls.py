from django.urls import path

from .views import IncidentDetailView, IncidentListView

urlpatterns = [
    path("incidents", IncidentListView.as_view(), name="incidents-list"),
    path("incidents/<uuid:pk>", IncidentDetailView.as_view(), name="incidents-detail"),
]
