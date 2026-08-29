import json
import time
import os
from collections import defaultdict

LOG_FILE = "waf_security.log"

# Règle IDS : Nombre d'attaques avant alerte de corrélation
BRUTE_FORCE_THRESHOLD = 3   
TIME_WINDOW = 10            # Fenêtre temporelle en secondes

ip_tracker = defaultdict(list)

def analyser_evenement(event):
    """ Analyse un événement de sécurité et applique les règles de corrélation """
    ip = event.get("source_ip", "Unknown")
    attack_type = event.get("attack_type", "Unknown")
    target = event.get("target_url", "")
    timestamp_str = event.get("timestamp", "")
    severity = event.get("severity", "LOW")

    now = time.time()

    # Règle 1 : Détection d'Attaque à Haute Sévérité
    if severity == "HIGH":
        print(f"\n[🔥 SIEM ALERT - HIGH SEVERITY]")
        print(f" └── Type       : {attack_type}")
        print(f" └── IP Source  : {ip}")
        print(f" └── Cible      : {target}")
        print(f" └── Timestamp  : {timestamp_str}")

    # Règle 2 : Corrélation Temporelle (Détection de Rafale / Scan)
    ip_tracker[ip].append(now)
    # Nettoyage de la mémoire tampon (conserver uniquement la fenêtre de 10s)
    ip_tracker[ip] = [t for t in ip_tracker[ip] if now - t <= TIME_WINDOW]

    if len(ip_tracker[ip]) >= BRUTE_FORCE_THRESHOLD:
        print(f"\n[🚨 SIEM CORRELATION ALERT - ATTACK BURST / SCAN DETECTED]")
        print(f" └── IP Source  : {ip}")
        print(f" └── Motif      : {len(ip_tracker[ip])} attaques bloquées en {TIME_WINDOW}s")
        print(f" └── Recommandation : Bannir l'IP au niveau du pare-feu hôte")
        ip_tracker[ip] = []  # Réinitialisation après alerte

def demarrer_siem():
    print("==================================================")
    print("   DÉMARRAGE DU MOTEUR SIEM / IDS (TIZIFIT SOC)")
    print(f"   Surveillance continue de : {LOG_FILE}")
    print("==================================================\n")

    if not os.path.exists(LOG_FILE):
        open(LOG_FILE, 'w', encoding="utf-8").close()

    with open(LOG_FILE, "r", encoding="utf-8") as f:
        # Se placer à la fin du fichier log existant
        f.seek(0, os.SEEK_END)
        
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.3)
                continue
            
            try:
                event = json.loads(line.strip())
                analyser_evenement(event)
            except json.JSONDecodeError:
                continue

if __name__ == "__main__":
    demarrer_siem()
