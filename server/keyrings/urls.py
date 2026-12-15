from django.urls import path

from . import mcp, oauth, views

urlpatterns = [
    path("", views.home, name="home"),
    path("healthz", views.healthz, name="healthz"),
    path("v1/sessions", views.create_session, name="create_session"),
    path("v1/sessions/current", views.current_session, name="current_session"),
    path("v1/pickup", views.pickup, name="pickup"),
    path("pickup", views.pickup_page, name="pickup_page"),
    path("mcp", mcp.endpoint, name="mcp"),
    path(
        ".well-known/oauth-protected-resource",
        oauth.protected_resource_metadata,
        name="oauth_protected_resource",
    ),
    path(
        ".well-known/oauth-protected-resource/mcp",
        oauth.protected_resource_metadata,
        name="oauth_protected_resource_mcp",
    ),
    path(
        ".well-known/oauth-authorization-server",
        oauth.authorization_server_metadata,
        name="oauth_authorization_server",
    ),
    path("oauth/register", oauth.register, name="oauth_register"),
    path("oauth/authorize", oauth.authorize, name="oauth_authorize"),
    path("oauth/token", oauth.token, name="oauth_token"),
    path("v1/keyrings/<str:name>", views.keyring_detail, name="keyring_detail"),
    path("v1/keyrings/<str:name>/unwrap", views.unwrap, name="unwrap"),
    path("approve/", views.pending_sessions, name="pending_sessions"),
    path("approve/<uuid:session_id>/", views.approve, name="approve"),
]
