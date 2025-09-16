# apps/ton_app/realtime_pipeline.py
from collections import deque
from threading import Thread, Event, Lock
from datetime import datetime
from .ml_utils import model, scaler, feature_names

import numpy as np

from scapy.all import sniff, TCP, UDP, ICMP, get_if_list

# ⚠️ Adapte ces imports à l’endroit où tu as défini le modèle, le scaler et feature_names
# Ex: from .ml_core import model, scaler, feature_names

EVENTS = deque(maxlen=300)
_LOCK = Lock()
_STOP = Event()
_THREAD = None

def _predict_one(length: float, protocol: str):
    """
    Construit X avec 'Length' et 'Protocol_<proto>', applique scaler + modèle,
    et renvoie (label, score).
    """
    # Crée un vecteur zéro avec l'ordre de tes colonnes
    X = np.zeros((1, len(feature_names)), dtype=float)

    # Position de la colonne Length
    try:
        idx_len = feature_names.index("Length")
        X[0, idx_len] = float(length)
    except ValueError:
        # Si 'Length' n'est pas dans feature_names, on remonte une erreur claire
        raise RuntimeError("La colonne 'Length' est absente de feature_names")

    # One-hot du protocole
    proto_col = f"Protocol_{protocol}"
    if proto_col in feature_names:
        X[0, feature_names.index(proto_col)] = 1.0
    else:
        # On peut choisir d'ignorer ou d'erreur. Ici on ignore (sera vu dans la qualité du score).
        pass

    # Scale + predict
    Xs = scaler.transform(X)
    pred = model.predict(Xs)[0]
    score = float(model.decision_function(Xs)[0])
    label = "Anomaly" if int(pred) == -1 else "Normal"
    return label, score


def _handle_packet(pkt):
    if _STOP.is_set():
        return
    try:
        length = len(pkt)
        if pkt.haslayer(TCP):
            proto = "TCP"
        elif pkt.haslayer(UDP):
            proto = "UDP"
        elif pkt.haslayer(ICMP):
            proto = "ICMP"
        else:
            # Ignore les autres (ARP, etc.) — tu peux les garder si tu as les colonnes qui vont bien
            return

        label, score = _predict_one(length, proto)
        item = {
            "ts": datetime.utcnow().isoformat(timespec="seconds") + "Z",
            "length": int(length),
            "protocol": proto,
            "prediction": label,
            "score": score,
        }
        with _LOCK:
            EVENTS.appendleft(item)

    except Exception as e:
        with _LOCK:
            EVENTS.appendleft({"ts": datetime.utcnow().isoformat()+"Z", "error": str(e)})


def _autodetect_iface(preferred="Wi-Fi"):
    try:
        for name in get_if_list():
            if preferred.lower() in name.lower():
                return name
    except Exception:
        pass
    return None  # laisser Scapy choisir


def start(interface=None, bpf_filter=None):
    """Démarre le sniff dans un thread daemon."""
    global _THREAD
    if _THREAD and _THREAD.is_alive():
        return False
    _STOP.clear()
    iface = interface or _autodetect_iface()
    _THREAD = Thread(
        target=lambda: sniff(prn=_handle_packet, iface=iface, filter=bpf_filter, store=False),
        daemon=True,
    )
    _THREAD.start()
    return True


def stop():
    """Demande l'arrêt (Scapy s'arrête au prochain paquet)."""
    _STOP.set()
    return True


def snapshot(limit=100):
    """Copie les N derniers événements pour l’API."""
    with _LOCK:
        return list(list(EVENTS)[:limit])
