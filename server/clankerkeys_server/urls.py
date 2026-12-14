from django.contrib import admin
from django.urls import include, path

admin.site.site_header = "clankerkeys"
admin.site.site_title = "clankerkeys"
admin.site.index_title = "Keyrings, clients and sessions"

urlpatterns = [
    path("admin/", admin.site.urls),
    path("", include("keyrings.urls")),
]
