import re
import json
from datetime import datetime
from flask import Flask, request, Response
import requests

app = Flask(__name__)

# Backend Flask (TiziFit)
BACKEND_URL = "http://127.0.0.1:5000"
LOG_FILE = "waf_security.log"

# Base de règles de détection (Signatures)
ATTACK_PATTERNS = {
    "XSS (Cross-Site Scripting)": re.compile(r"<script.*?>|javascript:|onload=|onerror=", re.IGNORECASE),
    "SQL Injection (SQLi)": re.compile(r"SELECT\s+.*?\s+FROM|UNION\s+SELECT|OR\s+1=1|DROP\s+TABLE|'--", re.IGNORECASE),
    "Path Traversal": re.compile(r"\.\./\.\./|\.\.\\\.\.\\|/etc/passwd", re.IGNORECASE)
}

def enregistrer_log_siem(ip_source, type_attaque, url_cible, methode):
    """ Génère un événement de sécurité JSON structuré pour le SIEM """
    # Normalisation IP local IPv6 -> IPv4
    if ip_source in ["::1", "localhost"]:
        ip_source = "127.0.0.1"

    event = {
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "service": "TiziFit-WAF",
        "source_ip": ip_source,
        "attack_type": type_attaque,
        "target_url": url_cible,
        "http_method": methode,
        "severity": "HIGH" if type_attaque in ["SQL Injection (SQLi)", "Path Traversal"] else "MEDIUM",
        "action": "BLOCKED"
    }
    
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(event) + "\n")

def inspecter_requete(payload):
    """ Inspecte les requêtes pour détecter les motifs d'attaque """
    for nom_attaque, pattern in ATTACK_PATTERNS.items():
        if pattern.search(payload):
            return nom_attaque
    return None

@app.route('/', defaults={'path': ''}, methods=['GET', 'POST', 'PUT', 'DELETE'])
@app.route('/<path:path>', methods=['GET', 'POST', 'PUT', 'DELETE'])
def proxy_waf(path):
    full_url = request.url
    body_data = request.get_data(as_text=True)
    payload_a_analyser = f"{full_url} {body_data}"

    attaque_detectee = inspecter_requete(payload_a_analyser)
    
    if attaque_detectee:
        ip_source = request.remote_addr
        print(f"\n[🚨 ALERTE WAF] Attaque bloquée ! Type: {attaque_detectee} | IP: {ip_source}")
        
        # Enregistrement du log JSON
        enregistrer_log_siem(ip_source, attaque_detectee, request.url, request.method)
        
        return Response(
            f"<h1>403 Forbidden - Accès Refusé par le WAF TiziFit</h1>"
            f"<p>Attaque détectée : {attaque_detectee}</p>", 
            status=403
        )

    # Transfert au backend TiziFit
    target_url = f"{BACKEND_URL}/{path}"
    try:
        resp = requests.request(
            method=request.method,
            url=target_url,
            headers={k: v for k, v in request.headers if k.lower() != 'host'},
            data=request.get_data(),
            cookies=request.cookies,
            allow_redirects=False
        )
        return Response(resp.content, resp.status_code, resp.headers.items())
    except requests.exceptions.ConnectionError:
        return Response("<h1>502 Bad Gateway - TiziFit Backend non disponible</h1>", status=502)

if __name__ == '__main__':
    print("==================================================")
    print("   DÉMARRAGE DU PARE-FEU WEB (WAF TIZIFIT)")
    print("   Écoute sur : http://127.0.0.1:8080")
    print("==================================================")
    app.run(port=8080)
