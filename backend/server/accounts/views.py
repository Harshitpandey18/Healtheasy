from rest_framework import status
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework_simplejwt.tokens import RefreshToken, TokenError
from rest_framework_simplejwt.views import TokenRefreshView
from rest_framework.decorators import api_view, permission_classes
from rest_framework.exceptions import AuthenticationFailed, ValidationError
from django.views.decorators.csrf import csrf_exempt
from django.http import JsonResponse
from django.contrib.auth import get_user_model
from datetime import timedelta
from django.utils.timezone import now
import uuid

from .models import Contact
from .serializers import UserRegistrationSerializer, UserLoginSerializer

User = get_user_model()


# ------------------- REGISTER -------------------
class RegisterView(APIView):
    permission_classes = [AllowAny]

    @csrf_exempt
    def post(self, request):
        serializer = UserRegistrationSerializer(data=request.data)
        if serializer.is_valid():
            user = serializer.save()
            refresh = RefreshToken.for_user(user)

            # Save refresh token in DB
            user.refresh_token = str(refresh)
            user.save()

            response = JsonResponse({
                'access_token': str(refresh.access_token),
                'refresh_token': str(refresh),
                'message': 'User registered successfully!'
            }, status=status.HTTP_201_CREATED)
            return response

        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)


# ------------------- LOGIN -------------------
class LoginView(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        serializer = UserLoginSerializer(data=request.data)
        if serializer.is_valid():
            user = serializer.validated_data
            if not user:
                raise AuthenticationFailed('Invalid username or password')

            # Generate JWT tokens
            refresh = RefreshToken.for_user(user)
            access_token = str(refresh.access_token)

            # Save refresh token in DB
            user.refresh_token = str(refresh)
            user.save()

            return JsonResponse({
                'access_token': access_token,
                'refresh_token': str(refresh),
                'message': 'Login successful',
                'role': user.role
            }, status=status.HTTP_200_OK)

        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)


# ------------------- CUSTOM REFRESH -------------------
class CustomTokenRefreshView(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        refresh_token = request.data.get('refresh')
        if not refresh_token:
            return Response({"detail": "Refresh token missing."}, status=status.HTTP_400_BAD_REQUEST)

        try:
            decoded_refresh = RefreshToken(refresh_token)
            user_id = decoded_refresh['user_id']
            user = User.objects.get(id=user_id)

            if user.refresh_token != refresh_token:
                return Response({"detail": "Invalid refresh token."}, status=status.HTTP_401_UNAUTHORIZED)

            new_refresh = RefreshToken.for_user(user)
            new_access = new_refresh.access_token

            # Save new refresh token in DB
            user.refresh_token = str(new_refresh)
            user.save()

            return JsonResponse({
                'access_token': str(new_access),
                'refresh_token': str(new_refresh),
                'message': 'New access token issued.'
            }, status=status.HTTP_200_OK)

        except TokenError:
            return Response({"detail": "Invalid or expired refresh token."}, status=status.HTTP_401_UNAUTHORIZED)
        except User.DoesNotExist:
            return Response({"detail": "User not found."}, status=status.HTTP_404_NOT_FOUND)


# ------------------- LOGOUT -------------------
class LogoutView(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request):
        user = request.user
        user.refresh_token = None
        user.save()
        return Response({"message": "Logged out successfully"}, status=status.HTTP_200_OK)


# ------------------- PASSWORD RESET -------------------
class PasswordForgetRequestView(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        email = request.data.get("email")
        if not email:
            return Response({"error": "Email is required"}, status=status.HTTP_400_BAD_REQUEST)

        try:
            user = User.objects.get(email=email)
            user.reset_token = uuid.uuid4()
            user.save(update_fields=["reset_token"])
            return Response({"message": "Reset password email sent."}, status=status.HTTP_200_OK)
        except User.DoesNotExist:
            return Response({"error": "User not found."}, status=status.HTTP_404_NOT_FOUND)


class PasswordForgetView(APIView):
    permission_classes = [AllowAny]

    def post(self, request, token):
        email = request.data.get("email")
        otp = request.data.get("otp")
        new_password = request.data.get("new_password")

        try:
            user = User.objects.get(email=email, otp=otp, reset_token=token)
        except User.DoesNotExist:
            raise ValidationError("Invalid OTP or reset token.")

        # Check OTP expiry (10 minutes)
        if now() - user.otp_created_at > timedelta(minutes=10):
            raise ValidationError("OTP expired. Request a new one.")

        user.set_password(new_password)
        user.otp = None
        user.reset_token = None
        user.save()

        return Response({"message": "Password reset successful."}, status=status.HTTP_200_OK)


# ------------------- DELETE USER -------------------
class DeleteUser(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request):
        user = request.user
        user.delete()
        return Response({"message": "User deleted successfully"}, status=status.HTTP_200_OK)


# ------------------- IS AUTHENTICATED -------------------
@api_view(["GET"])
@permission_classes([IsAuthenticated])
def isAuth(request):
    return Response({"Authenticated": True, 'user': request.user.id}, status=status.HTTP_200_OK)


# ------------------- CONTACT US -------------------
class ContactUs(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        name = request.data.get('name')
        email = request.data.get('email')
        message = request.data.get('message')
        Contact.objects.create(name=name, email=email, message=message)
        return Response({"message": "Your message has been received!"}, status=status.HTTP_201_CREATED)
