from django.urls import path
from rest_framework_simplejwt.views import TokenRefreshView

from .views import (
    AdminUserDetailView,
    AdminUserListCreateView,
    CurrentUserView,
    SOCLoginView,
    SOCRegisterView,
)

urlpatterns = [
    path("auth/register", SOCRegisterView.as_view(), name="auth-register"),
    path("auth/login", SOCLoginView.as_view(), name="auth-login"),
    path("auth/refresh", TokenRefreshView.as_view(), name="auth-refresh"),
    path("auth/me", CurrentUserView.as_view(), name="auth-me"),
    path("admin/users", AdminUserListCreateView.as_view(), name="admin-users-list"),
    path("admin/users/<uuid:pk>", AdminUserDetailView.as_view(), name="admin-users-detail"),
]
