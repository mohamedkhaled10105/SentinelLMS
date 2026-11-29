from django.urls import path

from . import views

app_name = "assessments"

urlpatterns = [
    path("<uuid:offering_pk>/assignments/add/", views.assignment_form, name="assignment_add"),
    path("assignments/<uuid:pk>/", views.assignment_detail, name="assignment"),
    path("assignments/<uuid:pk>/edit/", views.assignment_form, name="assignment_edit"),
    path("assignments/<uuid:pk>/delete/", views.assignment_delete, name="assignment_delete"),
    path("submissions/<uuid:pk>/download/", views.submission_download, name="submission_download"),
    path("receipts/verify/", views.receipt_verify, name="receipt_verify"),
    path("<uuid:offering_pk>/quizzes/add/", views.quiz_form, name="quiz_add"),
    path("quizzes/<uuid:pk>/", views.quiz_detail, name="quiz"),
    path("quizzes/<uuid:pk>/edit/", views.quiz_form, name="quiz_edit"),
    path("quizzes/<uuid:pk>/start/", views.quiz_start, name="quiz_start"),
    path("attempts/<uuid:pk>/", views.attempt, name="attempt"),
    path("<str:kind>/<uuid:pk>/grades/", views.gradebook, name="gradebook"),
    path("grade-sheets/", views.grade_sheets, name="grade_sheets"),
    path("grade-changes/", views.grade_changes, name="grade_changes"),
    path("grades/<uuid:pk>/change/<str:action>/", views.grade_change_action, name="grade_change"),
    path("my-grades/", views.my_grades, name="my_grades"),
]
