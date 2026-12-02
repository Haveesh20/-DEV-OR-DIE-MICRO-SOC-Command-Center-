from django.urls import path

from .views import AdminRuleDetailView, AdminRuleListCreateView, AdminSimulatorModeView

urlpatterns = [
    path("admin/rules", AdminRuleListCreateView.as_view(), name="admin-rules-list"),
    path("admin/rules/<uuid:pk>", AdminRuleDetailView.as_view(), name="admin-rules-detail"),
    path("admin/simulator/mode", AdminSimulatorModeView.as_view(), name="admin-simulator-mode"),
]
