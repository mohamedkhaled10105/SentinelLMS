from django.urls import path

from . import views

app_name = "attendance"

urlpatterns = [
    path("mine/", views.mine, name="mine"),
    path("<uuid:offering_pk>/", views.take, name="take"),
    path("advising/", views.advisees, name="advisees"),
    path("advising/<uuid:student_pk>/", views.advisee, name="advisee"),
]
