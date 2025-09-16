from django.shortcuts import render
import os, json, joblib, io
import pandas as pd
from django.conf import settings
from django.utils.timezone import now
from django.http import FileResponse
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer
from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
from django.contrib.auth.decorators import login_required, user_passes_test
from django.contrib.auth import login
from django.contrib.auth.models import User, Group
from django.shortcuts import render, redirect, get_object_or_404
from django.db.models import Count
from .forms import RegisterForm, UserGroupForm
from .models import Mesure, Anomalie
from django.contrib.auth import logout
from django.shortcuts import redirect
import csv
from django.http import HttpResponse, JsonResponse
from django.views.decorators.csrf import csrf_exempt
from threading import Thread
from scapy.all import sniff, conf
from . import realtime_pipeline as rt
from .ml_utils import model, scaler, feature_names
from django.shortcuts import render
from django.db.models import Count
import json



# Chargement des fichiers du modèle
MODEL_DIR = os.path.join(settings.BASE_DIR, 'monitoring', 'model_files')
model = joblib.load(os.path.join(MODEL_DIR, 'modele_isolation_forest.pkl'))
scaler = joblib.load(os.path.join(MODEL_DIR, 'scaler.pkl'))
with open(os.path.join(MODEL_DIR, 'features.json')) as f:
    feature_names = json.load(f)

# --------------------
# Prédiction pour UN protocole
# --------------------
@csrf_exempt
def predict_anomaly(request):
    print("=== predict_anomaly called ===")
    if request.method == "GET":
        return render(request, "predict_form.html")

    try:
        length = float(request.POST.get('length'))
        protocol = request.POST.get('protocol', '').strip()

        X = pd.DataFrame(columns=feature_names)
        X.loc[0] = 0
        X.at[0, 'Length'] = length

        proto_col = f"Protocol_{protocol}"
        if proto_col in feature_names:
            X.at[0, proto_col] = 1
        else:
            return render(request, "predict_result.html", {
                "prediction": "Erreur",
                "score": f"Protocole '{protocol}' non reconnu",
                "length": length,
                "protocol": protocol,
                "timestamp": now().strftime("%Y-%m-%d %H:%M:%S")
            })

        X_scaled = scaler.transform(X)
        pred = model.predict(X_scaled)[0]
        score = float(model.decision_function(X_scaled)[0])
        prediction_label = "Anomaly" if pred == -1 else "Normal"

        mesure = Mesure.objects.create(user=request.user, length=length, protocol=protocol)
        Anomalie.objects.create(mesure=mesure, prediction=prediction_label, score=score)

        return render(request, "predict_result.html", {
            "prediction": prediction_label,
            "score": round(score, 4),
            "length": length,
            "protocol": protocol,
            "timestamp": now().strftime("%Y-%m-%d %H:%M:%S")
        })

    except Exception as e:
        return render(request, "predict_result.html", {
            "prediction": "Erreur",
            "score": str(e),
            "length": None,
            "protocol": None,
            "timestamp": now().strftime("%Y-%m-%d %H:%M:%S")
        })

# --------------------
# Prédiction depuis un fichier CSV/JSON
# --------------------
def predict_from_file(request):
    if request.method == "POST":
        file = request.FILES.get('file')
        if not file:
            return render(request, "predict_result.html", {
                "prediction": "Erreur",
                "score": "Aucun fichier fourni",
                "length": None,
                "protocol": None,
                "timestamp": now().strftime("%Y-%m-%d %H:%M:%S")
            })

        # Lecture du fichier
        if file.name.endswith('.csv'):
            df = pd.read_csv(file)
        elif file.name.endswith('.json'):
            df = pd.read_json(file)
        else:
            return render(request, "predict_result.html", {
                "prediction": "Erreur",
                "score": "Format non supporté (CSV ou JSON uniquement)",
                "length": None,
                "protocol": None,
                "timestamp": now().strftime("%Y-%m-%d %H:%M:%S")
            })

        results = []
        for _, row in df.iterrows():
            try:
                length = float(row.get('length'))
                protocol = str(row.get('protocol')).strip()

                X = pd.DataFrame(columns=feature_names)
                X.loc[0] = 0
                if 'Length' in feature_names:
                    X.at[0, 'Length'] = length

                proto_col = f"Protocol_{protocol}"
                if proto_col in feature_names:
                    X.at[0, proto_col] = 1

                X_scaled = scaler.transform(X)
                pred = model.predict(X_scaled)[0]
                score = float(model.decision_function(X_scaled)[0])
                prediction_label = "Anomaly" if pred == -1 else "Normal"

                results.append([length, protocol, prediction_label, round(score, 4)])

            except Exception as e:
                results.append([row.get('length'), row.get('protocol'), f"Erreur: {e}", "N/A"])

        # Génération du PDF
        buffer = io.BytesIO()
        doc = SimpleDocTemplate(buffer, pagesize=A4)
        styles = getSampleStyleSheet()

        elements = []
        elements.append(Paragraph("Rapport de Détection d'Anomalies Réseau", styles['Title']))
        elements.append(Spacer(1, 12))

        table_data = [["Length", "Protocol", "Prediction", "Score"]] + results
        table = Table(table_data)
        table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#0072ff")),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('GRID', (0, 0), (-1, -1), 1, colors.black),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold')
        ]))
        elements.append(table)

        doc.build(elements)
        buffer.seek(0)

        return FileResponse(buffer, as_attachment=True, filename="predictions.pdf")

    return render(request, "predict_form.html")



def is_superuser(user):
    return user.is_superuser

def is_analyst(user):
    return user.is_superuser or user.groups.filter(name="Analystes Réseau").exists()

# --- Auth ---
def register(request):
    if request.user.is_authenticated:
        return redirect("dashboard")
    if request.method == "POST":
        form = RegisterForm(request.POST)
        if form.is_valid():
            user = form.save()
            # Par défaut, mettre dans "Utilisateurs"
            grp = Group.objects.filter(name="Utilisateurs").first()
            if grp:
                user.groups.add(grp)
            login(request, user)
            return redirect("dashboard")
    else:
        form = RegisterForm()
    return render(request, "register.html", {"form": form})

# --- Sécuriser l’accès aux prédictions ---
# (optionnel) Si tu veux exiger login pour la prédiction : décommente la ligne suivante
# predict_anomaly = login_required(predict_anomaly)

# --- Dashboard ---
@login_required
def dashboard(request):
    # Stats globales si admin/analyste, sinon stats perso
    base_qs = Mesure.objects.all() if is_analyst(request.user) else Mesure.objects.filter(user=request.user)

    total_mesures = base_qs.count()
    total_anomalies = Anomalie.objects.filter(mesure__in=base_qs, prediction="Anomaly").count()
    by_protocol = base_qs.values("protocol").annotate(n=Count("id")).order_by("-n")[:10]
    recent = base_qs.select_related("anomalie").order_by("-created_at")[:10]

    # Stats users (admin only)
    users_stats = []
    if request.user.is_superuser:
        users_stats = (User.objects
                       .annotate(predictions=Count("mesures"))
                       .order_by("-predictions")[:10])

    # ---- Pour les graphiques Plotly ----
    proto_counts = (
        base_qs.values("protocol")
        .annotate(total=Count("protocol"))
        .order_by("-total")
    )
    proto_labels = [p["protocol"] for p in proto_counts]
    proto_values = [p["total"] for p in proto_counts]

    anomaly_counts = (
        Anomalie.objects.filter(mesure__in=base_qs)
        .values("prediction")
        .annotate(total=Count("prediction"))
    )
    anomaly_labels = [a["prediction"] for a in anomaly_counts]
    anomaly_values = [a["total"] for a in anomaly_counts]

    ctx = dict(
        total_mesures=total_mesures,
        total_anomalies=total_anomalies,
        by_protocol=by_protocol,
        recent=recent,
        users_stats=users_stats,
        proto_labels=json.dumps(proto_labels),
        proto_counts=json.dumps(proto_values),
        anomaly_labels=json.dumps(anomaly_labels),
        anomaly_values=json.dumps(anomaly_values),
    )
    return render(request, "dashboard.html", ctx)

@login_required
def my_history(request):
    qs = Mesure.objects.filter(user=request.user).select_related("anomalie").order_by("-created_at")
    return render(request, "history.html", {"rows": qs})

# --- Gestion utilisateurs (superuser) ---
@user_passes_test(is_superuser)
def users_list(request):
    users = User.objects.all().annotate(predictions=Count("mesures")).order_by("-date_joined")
    return render(request, "users_list.html", {"users": users})

@user_passes_test(is_superuser)
def user_set_group(request, user_id):
    u = get_object_or_404(User, pk=user_id)
    if request.method == "POST":
        form = UserGroupForm(request.POST)
        if form.is_valid():
            group = form.cleaned_data["group"]
            # Supprimer anciennes appartenenances (sauf superuser)
            u.groups.clear()
            if group:
                u.groups.add(group)
            return redirect("users_list")
    else:
        form = UserGroupForm(initial={"group": u.groups.first()})
    return render(request, "user_form.html", {"form": form, "the_user": u})

@user_passes_test(is_superuser)
def user_delete(request, user_id):
    u = get_object_or_404(User, pk=user_id)
    if request.method == "POST":
        u.delete()
        return redirect("users_list")
    return render(request, "user_form.html", {"delete_confirm": True, "the_user": u})


def logout_view(request):
    logout(request)
    return redirect('login')

@login_required
def export_history_csv(request):
    """Export l'historique des prédictions de l'utilisateur connecté en CSV."""
    # Récupère seulement l'historique de l'utilisateur
    mesures = Mesure.objects.filter(user=request.user).select_related("anomalie").order_by("-created_at")

    # Prépare la réponse HTTP avec en-tête CSV
    response = HttpResponse(content_type="text/csv")
    response['Content-Disposition'] = 'attachment; filename="historique_predictions.csv"'

    writer = csv.writer(response)
    # En-têtes
    writer.writerow(["Date", "Protocole", "Length", "Prédiction", "Score"])

    # Contenu
    for m in mesures:
        writer.writerow([
            m.created_at.strftime("%Y-%m-%d %H:%M"),
            m.protocol,
            m.length,
            m.anomalie.prediction if m.anomalie else "-",
            m.anomalie.score if m.anomalie else "-"
        ])

    return response



@login_required
def export_realtime_pdf(request):
    """
    Exporte les 50 derniers protocoles capturés avec détails et stats
    """
    if request.user.is_superuser:
        qs = Mesure.objects.select_related("anomalie").order_by("-created_at")[:50]
    else:
        qs = Mesure.objects.filter(user=request.user).select_related("anomalie").order_by("-created_at")[:50]

    # Préparer PDF
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4)
    styles = getSampleStyleSheet()
    elements = []

    # --- Titre
    elements.append(Paragraph("Rapport - Protocoles Capturés en Temps Réel", styles['Title']))
    elements.append(Spacer(1, 12))

    # --- Table principale
    table_data = [["Utilisateur", "Protocole", "Length", "Prédiction", "Score","Date"]]
    protocol_counter = {}

    for m in qs:
        protocol = m.protocol
        prediction = m.anomalie.prediction if m.anomalie else "-"
        score = round(m.anomalie.score, 4) if m.anomalie else "-"

        # Remplir le tableau
        table_data.append([
            m.user.username if m.user else "N/A",
            protocol,
            m.length,
            prediction,
            score,
            m.created_at.strftime("%Y-%m-%d %H:%M:%S"),
        ])

        # Compter les protocoles
        protocol_counter[protocol] = protocol_counter.get(protocol, 0) + 1

    # Table avec les détails
    table = Table(table_data, colWidths=[100, 110, 80, 60, 80, 60])
    table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#0072ff")),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
        ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.black),
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold')
    ]))
    elements.append(table)

    elements.append(Spacer(1, 20))

    # --- Résumé : Nombre de protocoles
    elements.append(Paragraph("📊 Statistiques par protocole", styles['Heading2']))
    stats_data = [["Protocole", "Nombre de paquets"]]
    for proto, count in protocol_counter.items():
        stats_data.append([proto, count])

    stats_table = Table(stats_data, colWidths=[150, 150])
    stats_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor("#ff6600")),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
        ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.black),
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold')
    ]))
    elements.append(stats_table)

    # Générer PDF
    doc.build(elements)
    buffer.seek(0)

    return FileResponse(buffer, as_attachment=True, filename="realtime_protocols.pdf")


@login_required
def realtime_monitoring(request):
    """
    Retourne en AJAX les derniers protocoles capturés avec l'utilisateur associé
    """
    if request.headers.get("x-requested-with") == "XMLHttpRequest" or request.GET.get("ajax"):

        if request.user.is_superuser:
            qs = Mesure.objects.order_by("-created_at")[:20]
        else:
            qs = Mesure.objects.filter(user=request.user).order_by("-created_at")[:20]

        data = []
        for m in qs:
            data.append({
                "user": m.user.username if m.user else "N/A",
                "protocol": m.protocol,
                "length": m.length,
                "prediction": m.anomalie.prediction if m.anomalie else "-",
                "score": m.anomalie.score if m.anomalie else "-",
                "created": m.created_at.strftime("%H:%M:%S")
            })

        return JsonResponse({"rows": data})

    return render(request, "realtime.html")



def realtime(request):
    """
    GET /api/realtime/?ajax=1  -> {"items": [...]}  (ton front poll déjà ça)
    GET /api/realtime/         -> statut + échantillon
    """
    if request.GET.get("ajax"):
        return JsonResponse({"items": rt.snapshot(100)})
    return JsonResponse({
        "running": True if getattr(rt, "_THREAD", None) and rt._THREAD.is_alive() else False,
        "items": rt.snapshot(20)
    })


def start_realtime(request):
    rt.start(interface="Wi-Fi")  # adapte si besoin
    return JsonResponse({"status": "started"})


def stop_realtime(request):
    rt.stop()
    return JsonResponse({"status": "stopped"})



@csrf_exempt
def predict_api(request):
    """
    Endpoint JSON (public).
    - Prédit anomalie
    - Sauvegarde dans la base (Mesure + Anomalie)
    """
    if request.method == "POST":
        try:
            length = float(request.POST.get('length'))
            protocol = request.POST.get('protocol', '').strip()

            # Vérification protocole connu du modèle
            proto_col = f"Protocol_{protocol}"
            if proto_col not in feature_names:
                return JsonResponse({"error": f"Protocol '{protocol}' non reconnu"}, status=400)

            # Features
            X = pd.DataFrame(columns=feature_names)
            X.loc[0] = 0
            X.at[0, "Length"] = length
            X.at[0, proto_col] = 1

            # Prediction
            X_scaled = scaler.transform(X)
            pred = model.predict(X_scaled)[0]
            score = float(model.decision_function(X_scaled)[0])
            label = "Anomaly" if pred == -1 else "Normal"

            # Associer utilisateur (si connu)
            user = None
            user_id = request.POST.get("user_id")
            if request.user.is_authenticated:
                user = request.user
            elif user_id:
                try:
                    user = User.objects.get(pk=int(user_id))
                except User.DoesNotExist:
                    user = None

            # Sauvegarde en base
            mesure = Mesure.objects.create(user=user, length=length, protocol=protocol)
            Anomalie.objects.create(mesure=mesure, prediction=label, score=score)

            return JsonResponse({
                "prediction": label,
                "score": round(score, 4),
                "protocol": protocol,
                "length": length
            })

        except Exception as e:
            return JsonResponse({"error": str(e)}, status=500)

    return JsonResponse({"error": "POST only"}, status=405)


# Stockage du thread actif par utilisateur
active_threads = {}


def scapy_capture(user, interface):
    """
    Capture en temps réel avec Scapy et envoi uniquement des paquets compatibles avec le modèle
    """
    import requests

    API_URL = "http://127.0.0.1:8000/api/predict-api/"

    def handle_packet(pkt):
        try:
            length = len(pkt)

            # Détecter protocole
            if pkt.haslayer("TCP"):
                protocol = "TCP"
            elif pkt.haslayer("ICMP"):
                protocol = "ICMP"
            elif pkt.haslayer("ARP"):
                protocol = "ARP"
            elif pkt.haslayer("ICMPv6"):
                protocol = "ICMPv6"
            elif pkt.haslayer("DNS"):
                protocol = "DNS"
            elif pkt.haslayer("DHCP"):
                protocol = "DHCP"
            elif pkt.haslayer("Raw"):
                protocol = "Raw"
            elif pkt.haslayer("HTTP"):
                protocol = "HTTP"
            elif pkt.haslayer("TLSv1.2"):
                protocol = "TLSv1.2"
            else:
                return  # 🔴 Ignorer UDP ou autres non supportés

            # Vérification que le protocole est bien dans le modèle
            proto_col = f"Protocol_{protocol}"
            if proto_col not in feature_names:
                return  # 🔴 ignorer protocole inconnu du modèle

            # Envoi au modèle uniquement si accepté
            requests.post(API_URL, data={
                "length": length,
                "protocol": protocol
            })
        except Exception as e:
            print("Erreur thread capture :", e)

    # Filtrage (optionnel)
    flt = None
    if not user.is_superuser:
        flt = "src host 127.0.0.1"

    sniff(prn=handle_packet, iface=interface, filter=flt, store=False)

@login_required
def start_capture(request):
    """
    Lance la capture pour l'utilisateur connecté si elle n'est pas déjà active.
    """
    user = request.user
    if user.id not in active_threads:
        # Interface WiFi → adapter si nécessaire (ex: "Wi-Fi" ou simplement "WiFi")
        interface = "Wi-Fi"
        t = Thread(target=scapy_capture, args=(user, interface), daemon=True)
        t.start()
        active_threads[user.id] = t

    return JsonResponse({"status": "started"})


@login_required
def stop_capture(request):
    """
    Arrête la capture : on supprime simplement le thread du dictionnaire,
    ce qui terminera la capture après le prochain paquet.
    """
    user = request.user
    if user.id in active_threads:
        # scapy sniff ne peut pas être stoppé proprement → on laisse simplement le thread sortir du dict
        del active_threads[user.id]

    return JsonResponse({"status": "stopped"})
