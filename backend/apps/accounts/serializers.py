from django.contrib.auth import get_user_model
from rest_framework import serializers
from rest_framework.exceptions import AuthenticationFailed
from rest_framework_simplejwt.serializers import TokenObtainPairSerializer

User = get_user_model()


class UserSerializer(serializers.ModelSerializer):
    """Public user representation returned by auth and admin endpoints."""

    class Meta:
        model = User
        fields = (
            "id",
            "username",
            "email",
            "first_name",
            "last_name",
            "role",
            "system_id",
            "is_active",
            "created_at",
        )
        read_only_fields = ("id", "created_at")


class AdminCreateUserSerializer(serializers.ModelSerializer):
    """Serializer for Admin-driven user creation."""

    password = serializers.CharField(write_only=True, min_length=8)

    class Meta:
        model = User
        fields = (
            "id",
            "username",
            "email",
            "password",
            "first_name",
            "last_name",
            "role",
            "system_id",
            "is_active",
        )
        read_only_fields = ("id",)

    def create(self, validated_data):
        password = validated_data.pop("password")
        user = User(**validated_data)
        user.set_password(password)
        user.save()
        return user


class RegisterSerializer(serializers.ModelSerializer):
    """Self-service registration serializer for Admin, Analyst, and User roles."""

    password = serializers.CharField(write_only=True, min_length=8)
    role = serializers.ChoiceField(choices=User.Role.choices, default=User.Role.USER)
    system_id = serializers.CharField(max_length=120, required=False, allow_blank=True, default="")

    class Meta:
        model = User
        fields = (
            "id",
            "username",
            "email",
            "password",
            "first_name",
            "last_name",
            "role",
            "system_id",
        )
        read_only_fields = ("id",)

    def validate_username(self, value: str) -> str:
        cleaned = value.strip()
        if User.objects.filter(username__iexact=cleaned).exists():
            raise serializers.ValidationError("A user with this username already exists.")
        return cleaned

    def validate_email(self, value: str) -> str:
        cleaned = value.strip().lower()
        if User.objects.filter(email__iexact=cleaned).exists():
            raise serializers.ValidationError("A user with this email already exists.")
        return cleaned

    def create(self, validated_data):
        password = validated_data.pop("password")
        system_id = validated_data.get("system_id", "").strip()
        if validated_data.get("role") == User.Role.USER and not system_id:
            system_id = f"sys-{validated_data['username'].lower()}"
        validated_data["system_id"] = system_id
        user = User(**validated_data)
        user.set_password(password)
        user.save()
        return user


class SOCLoginSerializer(TokenObtainPairSerializer):
    """Accepts username or email, optional role check, and returns JWT pair + profile."""

    role = serializers.ChoiceField(
        choices=User.Role.choices,
        required=False,
        allow_blank=True,
        write_only=True,
    )

    def validate(self, attrs):
        expected_role = attrs.pop("role", None) or None
        identifier = attrs.get(self.username_field, "")
        if "@" in identifier:
            matched = User.objects.filter(email__iexact=identifier).first()
            if matched:
                attrs[self.username_field] = matched.username

        data = super().validate(attrs)
        if expected_role and self.user.role != expected_role:
            raise AuthenticationFailed(
                f"Account '{self.user.username}' is registered as "
                f"{self.user.role}, not {expected_role}."
            )
        data["user"] = UserSerializer(self.user).data
        return data
