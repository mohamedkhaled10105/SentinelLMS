from django.urls import path

from . import views

app_name = "reports"

urlpatterns = [
    path("institution/", views.dashboard, name="dashboard"),
    path("faculty/", views.faculties, name="faculties"),
    path("faculty/<uuid:pk>/", views.faculty, name="faculty"),
    path("qa/", views.qa, name="qa"),
    path("qa/<uuid:offering_pk>/results/", views.qa_results, name="qa_results"),
    path("transcripts/", views.transcript_lookup, name="transcript_lookup"),
    path("transcripts/<uuid:student_pk>/", views.transcript, name="transcript"),
    path("transcripts/verify/", views.transcript_verify, name="transcript_verify"),
    path("exams/", views.exam_timetable, name="exams"),
    path("exams/mine/", views.my_exams, name="my_exams"),
]
