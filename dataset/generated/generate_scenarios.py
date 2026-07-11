"""
Générateur de dataset simulé pour le moteur de corrélation d'alertes télécom.

Produit un fichier CSV unique (multi-sources) mélangeant des événements
bruts hétérogènes couvrant les 7 scénarios du cahier des charges :

1. Brute force SSH
2. Scan réseau
3. VPN instable
4. Site wireless indisponible
5. Accès admin suspect
6. Règle firewall critique / risque DMZ
7. Événements faibles isolés (bruit, doivent rester informationnels)

Le format de sortie est volontairement hétérogène (colonnes différentes,
criticités en anglais/français, dates dans des formats différents) afin
de tester réellement le module de normalisation.
"""

import csv
import random
from datetime import datetime, timedelta
from pathlib import Path

random.seed(42)

OUT_DIR = Path(__file__).resolve().parents[1] / "raw"
OUT_DIR.mkdir(parents=True, exist_ok=True)

BASE_TIME = datetime(2026, 7, 6, 8, 0, 0)

FIELDNAMES = [
    "event_id", "timestamp", "source_tool", "site", "zone", "asset",
    "asset_type", "src_ip", "dst_ip", "category", "event_type",
    "severity_initial", "message",
]

rows = []
counter = 1


def add_event(minutes_offset, source_tool, site, zone, asset, asset_type,
              src_ip, dst_ip, category, event_type, severity, message,
              ts_format="iso"):
    global counter
    ts = BASE_TIME + timedelta(minutes=minutes_offset)
    if ts_format == "iso":
        ts_str = ts.strftime("%Y-%m-%d %H:%M:%S")
    elif ts_format == "slash":
        ts_str = ts.strftime("%d/%m/%Y %H:%M")
    else:
        ts_str = ts.isoformat()
    rows.append({
        "event_id": f"EVT-{counter:04d}",
        "timestamp": ts_str,
        "source_tool": source_tool,
        "site": site,
        "zone": zone,
        "asset": asset,
        "asset_type": asset_type,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "category": category,
        "event_type": event_type,
        "severity_initial": severity,
        "message": message,
    })
    counter += 1


# --- Scénario 1 : Brute force SSH (Wazuh + Firewall) ---------------------
attacker_ip = "203.0.113.45"
for i in range(6):
    add_event(0 + i, "Wazuh", "Site DataCenter", "LAN", "Server-Linux-01",
              "server", attacker_ip, "10.10.1.20", "Authentication",
              "SSH failed login", "high",
              f"Failed password for user admin from {attacker_ip}")
add_event(6, "Firewall", "Site DataCenter", "LAN", "FW-01", "firewall",
          attacker_ip, "10.10.1.20", "Firewall", "deny",
          "medium", f"Deny SSH repeated attempts from {attacker_ip}")

# --- Scénario 2 : Scan réseau (Snort + Firewall) --------------------------
scanner_ip = "198.51.100.77"
for port in [22, 80, 443, 3389, 8080]:
    add_event(20, "Snort", "Site DataCenter", "DMZ", "IDS-Sensor-01", "ids",
              scanner_ip, "172.16.5.10", "IDS", "port scan",
              "Medium", f"Possible scan detected on port {port}")
for port in [22, 3389]:
    add_event(21, "Firewall", "Site DataCenter", "DMZ", "FW-01", "firewall",
              scanner_ip, "172.16.5.10", "Firewall", "deny",
              "low", f"Deny connection port {port}", ts_format="slash")

# --- Scénario 3 : VPN instable (VPN + Firewall + supervision) -------------
for i in range(4):
    add_event(40 + i * 2, "VPN-Gateway", "Site Wireless B", "VPN", "VPN-GW-01",
              "vpn", "10.20.0.5", "10.20.0.1", "VPN",
              "tunnel down" if i % 2 == 0 else "tunnel up",
              "Critical" if i % 2 == 0 else "Info",
              "IPsec phase2 negotiation failed")
add_event(48, "Zabbix", "Site Wireless B", "WAN", "Router-B", "router",
          None, None, "Availability", "packet loss high", "high",
          "Packet loss 18% detected on WAN link")

# --- Scénario 4 : Site wireless indisponible (Zabbix) ---------------------
for i in range(3):
    add_event(60 + i, "Zabbix", "Site Wireless A", "WAN", "Antenna-A1",
              "network_equipment", None, None, "Availability",
              "host down", "Critical", "Equipment unreachable - ping timeout")
add_event(63, "Zabbix", "Site Wireless A", "WAN", "Antenna-A1",
          "network_equipment", None, None, "Availability",
          "latency high", "High", "Latency above 400ms")

# --- Scénario 5 : Accès admin suspect (Wazuh) -----------------------------
admin_ip = "45.33.10.12"
add_event(80, "Wazuh", "Site DataCenter", "Admin", "Server-Core-01",
          "server", admin_ip, "10.10.1.5", "Authentication",
          "SSH failed login", "medium", "Failed login attempt admin account")
add_event(81, "Wazuh", "Site DataCenter", "Admin", "Server-Core-01",
          "server", admin_ip, "10.10.1.5", "Authentication",
          "SSH successful login", "high",
          "Successful admin login outside business hours (02:14)")

# --- Scénario 6 : Règle firewall critique / risque DMZ --------------------
for i in range(5):
    add_event(100 + i, "Firewall", "Site DataCenter", "DMZ", "FW-02",
              "firewall", "10.10.2.30", "10.10.0.50", "Firewall",
              "allow", "medium",
              "Flux DMZ vers LAN autorisé - règle permissive détectée")

# --- Scénario 7 : Événements faibles isolés (bruit, non corrélés) --------
noise_events = [
    ("Zabbix", "Site Wireless C", "WAN", "Switch-C1", "switch", "Availability",
     "interface flap", "Low", "Brief interface flap, auto-recovered"),
    ("Wazuh", "Site DataCenter", "LAN", "Server-Test-01", "server",
     "Authentication", "SSH failed login", "Info",
     "Single failed login, likely typo"),
    ("Firewall", "Site DataCenter", "LAN", "FW-01", "firewall", "Firewall",
     "deny", "Info", "Single deny, routine traffic"),
]
for idx, (tool, site, zone, asset, atype, cat, etype, sev, msg) in enumerate(noise_events):
    add_event(150 + idx * 30, tool, site, zone, asset, atype, None, None,
              cat, etype, sev, msg)

# --- Écriture du CSV -------------------------------------------------------
out_file = OUT_DIR / "alerts_multisource.csv"
with open(out_file, "w", newline="", encoding="utf-8") as f:
    writer = csv.DictWriter(f, fieldnames=FIELDNAMES)
    writer.writeheader()
    writer.writerows(rows)

print(f"{len(rows)} événements générés -> {out_file}")
