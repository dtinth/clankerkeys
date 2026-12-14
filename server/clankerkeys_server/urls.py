from django.contrib import admin
from django.urls import include, path

from keyrings import github_auth

admin.site.site_header = "clankerkeys"
admin.site.site_title = "clankerkeys"
admin.site.index_title = "Keyrings, clients and sessions"
admin.site.login_template = "keyrings/admin_login.html"

urlpatterns = [
    # Before admin.site.urls, so the admin's login page is ours.
    path("admin/login/", github_auth.login_page, name="login"),
    path("accounts/github/login/", github_auth.github_start, name="github_login"),
    path("accounts/github/login/callback/", github_auth.github_callback, name="github_callback"),
    path("admin/", admin.site.urls),
    path("", include("keyrings.urls")),
]
