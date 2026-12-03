from django.contrib.auth import get_user_model
from rest_framework import generics, status
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework_simplejwt.tokens import RefreshToken
from rest_framework_simplejwt.views import TokenObtainPairView

from .permissions import IsAdmin
from .serializers import (
    AdminCreateUserSerializer,
    RegisterSerializer,
    SOCLoginSerializer,
    UserSerializer,
)

User = get_user_model()


class SOCRegisterView(APIView):
    """Public registration endpoint supporting Admin, Analyst, and User roles."""

    permission_classes = [AllowAny]

    def post(self, request):
        serializer = RegisterSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        user = serializer.save()
        refresh = RefreshToken.for_user(user)
        return Response(
            {
                "access": str(refresh.access_token),
                "refresh": str(refresh),
                "user": UserSerializer(user).data,
            },
            status=status.HTTP_201_CREATED,
        )


class SOCLoginView(TokenObtainPairView):
    """Authenticate a user and return JWT tokens + profile."""

    serializer_class = SOCLoginSerializer


class CurrentUserView(APIView):
    """Return the currently authenticated user's profile and role."""

    permission_classes = [IsAuthenticated]

    def get(self, request):
        return Response(UserSerializer(request.user).data)


class AdminUserListCreateView(generics.ListCreateAPIView):
    """Admin-only endpoint to list and provision SOC users."""

    queryset = User.objects.all().order_by("created_at")
    permission_classes = [IsAdmin]

    def get_serializer_class(self):
        if self.request.method == "POST":
            return AdminCreateUserSerializer
        return UserSerializer


class AdminUserDetailView(generics.RetrieveUpdateAPIView):
    """Admin-only endpoint to inspect or update a user's role or active state."""

    queryset = User.objects.all()
    serializer_class = UserSerializer
    permission_classes = [IsAdmin]
