from django.db import models
from django.contrib.auth.models import User

class Mesure(models.Model):
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name="mesures", null=True, blank=True)  # <-- temporairement optionnel
    length = models.FloatField()
    protocol = models.CharField(max_length=50)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.protocol} ({self.length}) - {self.created_at:%Y-%m-%d %H:%M}"

class Anomalie(models.Model):
    mesure = models.OneToOneField(Mesure, on_delete=models.CASCADE, related_name="anomalie")
    prediction = models.CharField(max_length=20)  # "Anomaly" / "Normal" / "Erreur"
    score = models.FloatField(null=True, blank=True)  # <-- temporairement optionnel
