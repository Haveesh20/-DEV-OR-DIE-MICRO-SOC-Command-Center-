from django.contrib.auth import get_user_model
from rest_framework import serializers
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
            "is_active",
        )
        read_only_fields = ("id",)

    def create(self, validated_data):
        password = validated_data.pop("password")
        user = User(**validated_data)
        user.set_password(password)
        user.save()
        return user


class SOCLoginSerializer(TokenObtainPairSerializer):
    """Accepts username or email and returns JWT pair plus serialized user profile."""

    def validate(self, attrs):
        identifier = attrs.get(self.username_field, "")
        if "@" in identifier:
            matched = User.objects.filter(email__iexact=identifier).first()
            if matched:
                attrs[self.username_field] = matched.username

        data = super().validate(attrs)
        data["user"] = UserSerializer(self.user).data
        return data
