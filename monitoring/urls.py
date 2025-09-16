from django.urls import path
from django.contrib.auth import views as auth_views
from . import views   # <- très important

urlpatterns = [
    path("api/realtime/", views.realtime, name="realtime"),
    path("api/realtime/start/", views.start_realtime, name="realtime-start"),
    path("api/realtime/stop/", views.stop_realtime, name="realtime-stop"),

    # Prédiction
    path("predict/", views.predict_anomaly, name="predict_anomaly"),
    path("predict_file/", views.predict_from_file, name="predict_from_file"),
    path("predict-api/", views.predict_api, name="predict-api"),

    # Auth
    path("login/", auth_views.LoginView.as_view(template_name="login.html"), name="login"),
    path("logout/", views.logout_view, name="logout"),
    path("register/", views.register, name="register"),

    # Tableaux de bord
    path("dashboard/", views.dashboard, name="dashboard"),
    path("history/", views.my_history, name="history"),
    path("history/export/", views.export_history_csv, name="export_history_csv"),
    path("realtime/export/", views.export_realtime_pdf, name="export_realtime_pdf"),


    # Gestion utilisateurs (admin)
    path("users/", views.users_list, name="users_list"),
    path("users/<int:user_id>/group/", views.user_set_group, name="user_set_group"),
    path("users/<int:user_id>/delete/", views.user_delete, name="user_delete"),

    path("realtime/", views.realtime_monitoring, name="realtime_monitoring"),
    path("realtime/start/", views.start_capture, name="start_capture"),
    path("realtime/stop/", views.stop_capture, name="stop_capture"),
]
