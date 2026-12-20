from django.conf import settings
from django.contrib import admin
from django.urls import path, include, re_path
from django.views import static

from .app.urls import urlpatterns as app_urlpatterns

urlpatterns = [
    path("", include(app_urlpatterns)),
    path("api/1/auth/social/", include("social_django.urls", namespace="social")),
    path("admin/", admin.site.urls),
    # Outside DEBUG nothing serves the admin's assets (collectstatic fills
    # STATIC_ROOT in the image); the Django admin is where McpClients are managed
    re_path(r"^static/(?P<path>.*)$", static.serve, {"document_root": settings.STATIC_ROOT}),
]
