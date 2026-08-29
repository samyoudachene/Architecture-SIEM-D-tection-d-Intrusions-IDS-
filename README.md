---

## 📊 Projet 3 : Architecture SIEM & Détection d'Intrusions (IDS)

Afin d'assurer une visibilité en temps réel sur les tentatives d'intrusion, le projet intègre un moteur **SIEM/IDS léger** connecté au Pare-feu WAF.

### 🛡️ Fonctionnalités du SIEM / SOC Engine
* **Ingestion de Logs Normalisés :** Le WAF génère des journaux au format **JSON** (`waf_security.log`) incluant horodatage ISO, IP source (IPv4/IPv6 normalisée), URI cible, type d'attaque et niveau de sévérité.
* **Analyse Temporelle & Corrélation :** Détection comportementale des rafales d'attaques (Scans / Brute-Force) sur une fenêtre glissante de 10 secondes.
* **Alerting Différencié :** Classification automatique des événements par niveau de criticité (`HIGH` pour SQLi/Path Traversal, `MEDIUM` pour XSS).

### 📐 Architecture du SIEM

```text
[ Client / Attaquant ]
          │
          ▼ (Port 8080)
┌─────────────────────────────────────────┐
│     Reverse-Proxy WAF (waf.py)          │ ──> [ Bloque 403 ]
└──────────────────┬──────────────────────┘
                   │ Génère des logs JSON
                   ▼
┌─────────────────────────────────────────┐
│        Fichier : waf_security.log        │
└──────────────────┬──────────────────────┘
                   │ Lecture en continu (Tail)
                   ▼
┌─────────────────────────────────────────┐
│   Moteur SIEM/IDS (siem_engine.py)     │ ──> [ Alertes Corrélation SOC ]
└─────────────────────────────────────────┘

🧪 Démo de la Détection de Rafale d'Attaques (PoC)
Exécution d'un script de test simulant une attaque automatisée (4 requêtes malveillantes sous la barre des 10 secondes) :

1..4 | ForEach-Object { curl.exe -s "[http://127.0.0.1:8080/?q=](http://127.0.0.1:8080/?q=)<script>alert($_)</script>" }

Sortie de la console du SIEM (siem_engine.py) :

[🚨 SIEM CORRELATION ALERT - ATTACK BURST / SCAN DETECTED]
 └── IP Source  : 127.0.0.1
 └── Motif      : 4 attaques bloquées en 10s
 └── Recommandation : Bannir l'IP au niveau du pare-feu hôte
