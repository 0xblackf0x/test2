from django.urls import path

from . import views

urlpatterns = [
    path("", views.index, name="index"),
    path("utils/testconn", views.testconn, name="testconn"),
    path("utils/ssrf", views.ssrf_demo, name="ssrf"),
    path("utils/filerunner", views.filerunner, name="filerunner"),
    path("utils/userlookup", views.userlookup, name="userlookup"),
    path("utils/xxe", views.demo_xxe, name="demo_xxe"),
    path("utils/deserialize", views.demo_deserialize, name="demo_deserialize"),
    path("utils/redos", views.demo_redos, name="demo_redos"),
    path("utils/path-read", views.demo_path_read, name="demo_path_read"),
]
