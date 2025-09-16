import os, json, joblib
import pandas as pd
from django.conf import settings

# Répertoire du modèle
MODEL_DIR = os.path.join(settings.BASE_DIR, 'monitoring', 'model_files')

# Charger les fichiers
model = joblib.load(os.path.join(MODEL_DIR, 'modele_isolation_forest.pkl'))
scaler = joblib.load(os.path.join(MODEL_DIR, 'scaler.pkl'))
with open(os.path.join(MODEL_DIR, 'features.json')) as f:
    feature_names = json.load(f)
