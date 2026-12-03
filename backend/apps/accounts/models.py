import uuid

from django.contrib.auth.models import AbstractUser
from django.db import models


class User(AbstractUser):
    """Custom SOC Sentinel user with Admin / Analyst / User RBAC roles."""

    class Role(models.TextChoices):
        ADMIN = "ADMIN", "Admin"
        ANALYST = "ANALYST", "Analyst"
        USER = "USER", "User"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    email = models.EmailField(unique=True)
    role = models.CharField(
        max_length=16,
        choices=Role.choices,
        default=Role.USER,
    )
    system_id = models.CharField(max_length=120, blank=True, default="", db_index=True)
    created_at = models.DateTimeField(auto_now_add=True)

    @property
    def is_soc_admin(self) -> bool:
        return self.role == self.Role.ADMIN or self.is_superuser

    @property
    def is_soc_analyst(self) -> bool:
        return self.is_soc_admin or self.role == self.Role.ANALYST

    @property
    def is_end_user(self) -> bool:
        return self.role == self.Role.USER and not self.is_superuser

    def save(self, *args, **kwargs):
        if self.role == self.Role.USER and not self.system_id and self.username:
            self.system_id = f"sys-{self.username.lower()}"
        super().save(*args, **kwargs)

    def __str__(self) -> str:
        return f"{self.username} ({self.role})"
