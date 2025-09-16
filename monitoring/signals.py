from django.db.models.signals import post_migrate
from django.dispatch import receiver
from django.contrib.auth.models import Group, Permission
from django.contrib.contenttypes.models import ContentType
from .models import Mesure, Anomalie

@receiver(post_migrate)
def create_default_groups(sender, **kwargs):
    if sender.label != "monitoring":
        return
    analysts, _ = Group.objects.get_or_create(name="Analystes Réseau")
    users, _ = Group.objects.get_or_create(name="Utilisateurs")

    # Exemple : donner aux Analystes la permission de voir toutes les mesures/anomalies
    ct_mesure = ContentType.objects.get_for_model(Mesure)
    ct_anom = ContentType.objects.get_for_model(Anomalie)
    view_mesure = Permission.objects.get(codename="view_mesure", content_type=ct_mesure)
    view_anomalie = Permission.objects.get(codename="view_anomalie", content_type=ct_anom)
    analysts.permissions.add(view_mesure, view_anomalie)
