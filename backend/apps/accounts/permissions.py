from rest_framework.permissions import BasePermission


class IsAdmin(BasePermission):
    """Grants access only to authenticated SOC Admin users."""

    message = "Admin role required to perform this action."

    def has_permission(self, request, view) -> bool:
        user = request.user
        return bool(user and user.is_authenticated and user.is_soc_admin)


class IsAnalystOrAdmin(BasePermission):
    """Grants access to authenticated SOC Analysts and Admins."""

    message = "SOC Analyst or Admin authentication required."

    def has_permission(self, request, view) -> bool:
        user = request.user
        return bool(
            user
            and user.is_authenticated
            and (user.is_soc_admin or user.role == user.Role.ANALYST)
        )
