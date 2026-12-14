from django.urls import path

from . import views

urlpatterns = [
    path("", views.home, name="home"),
    path("healthz", views.healthz, name="healthz"),
    path("v1/sessions", views.create_session, name="create_session"),
    path("v1/sessions/current", views.current_session, name="current_session"),
    path("v1/keyrings/<str:name>", views.keyring_detail, name="keyring_detail"),
    path("v1/keyrings/<str:name>/unwrap", views.unwrap, name="unwrap"),
    path("approve/", views.pending_sessions, name="pending_sessions"),
    path("approve/<uuid:session_id>/", views.approve, name="approve"),
]
