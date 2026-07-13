#!/usr/bin/env python3

import json
import os
import re
from pymetasploit3.msfrpc import MsfRpcClient

G = '\033[92m'
Y = '\033[93m'
R = '\033[91m'
B = '\033[94m'
C = '\033[96m'
W = '\033[0m'
BOLD = '\033[1m'

MSF_MOT_DE_PASSE = "varkas_pass"
MSF_PORT         = 55553
MSF_HOTE         = "127.0.0.1"

def extraire_produit_dynamique(version_detectee: str, service: str) -> str:
    if not version_detectee:
        return service

    patterns = [
        r'([A-Za-z][A-Za-z0-9\+\._-]+)\s+[\d\.]+',
        r'([A-Za-z][A-Za-z0-9\+\._-]+)/[\d\.]+',
        r'^([A-Za-z][A-Za-z0-9\+\._-]+)\s',
        r'([A-Za-z][A-Za-z0-9\+\._-]+)$',
    ]

    for pattern in patterns:
        match = re.search(pattern, version_detectee, re.IGNORECASE)
        if match:
            produit = match.group(1).lower()
            produit = re.sub(r'[^\w\+\.-]', '', produit)
            if len(produit) > 2:
                return produit

    mots = version_detectee.split()
    for mot in mots[:3]:
        mot_propre = re.sub(r'[^\w\+\.-]', '', mot).lower()
        if len(mot_propre) > 2 and not mot_propre.isdigit():
            return mot_propre

    return service.lower()

def rechercher_module_pour_port(client, port, service, product):
    if port == 1524 or service == "bindshell":
        return {"module_msf": "CONNEXION_DIRECTE", "score_confiance": 100}

    mapping_service = {
        "netbios-ssn": "samba",
        "microsoft-ds": "samba",
        "ftp": "ftp",
        "postgresql": "postgres",
        "http": "http",
        "ssh": "ssh",
        "mysql": "mysql",
        "smtp": "smtp",
        "telnet": "telnet"
    }

    label = mapping_service.get(service.lower())
    if not label:
        return None

    query = product if product and len(product) > 2 else label

    try:
        resultats = client.modules.search(query)
        meilleur_module, score_max = None, -1

        for mod in resultats:
            if mod.get("type") != "exploit":
                continue
            fullname = mod.get("fullname").lower()

            if f"/{label}/" in fullname:
                score = 0

                if mod.get("rank") == "excellent":
                    score += 40
                if "/linux/" in fullname or "/unix/" in fullname:
                    score += 30
                elif "/multi/" in fullname:
                    score += 20
                if any(k in fullname for k in ["payload", "usermap", "backdoor"]):
                    score += 30

                if score > score_max:
                    score_max, meilleur_module = score, mod

        if meilleur_module and score_max >= 70:
            return {
                "module_msf": meilleur_module["fullname"],
                "score_confiance": min(score_max, 100)
            }
    except Exception:
        pass
    return None

def propager_versions_smb(ports):
    version_smb = None

    for port in ports:
        if port.get("port") == 445 and port.get("version_detectee"):
            version_smb = port.get("version_detectee")
            break

    # Copy port 445 version to port 139 when 139 has no version string
    if version_smb:
        for port in ports:
            if port.get("port") == 139 and not port.get("version_detectee"):
                port["version_detectee"] = version_smb
                print(f"[{Y}*{W}] Propagation SMB : version du port 445 copiée vers le port 139")

    return ports

def main():
    print(f"{C}" + "-" * 80)
    print(f"{B}{BOLD}      RED BOT - PHASE 4 : ANALYSE ET TRIAGE DES VECTEURS (DYNAMIQUE){W}")
    print(f"{C}" + "-" * 80 + f"{W}")

    try:
        client = MsfRpcClient(MSF_MOT_DE_PASSE, port=MSF_PORT, server=MSF_HOTE, ssl=False)
        print(f"[{G}OK{W}] Connexion Metasploit RPC établie.")
    except Exception as e:
        print(f"[{R}ERR{W}] Impossible de se connecter à Metasploit : {e}")
        return

    if not os.path.exists("resultats_complets.json"):
        print(f"[{R}ERR{W}] Fichier source 'resultats_complets.json' introuvable.")
        return

    with open("resultats_complets.json", "r", encoding="utf-8") as f:
        data = json.load(f)

    plan_audit = []

    for hote in data.get("hosts", []):
        ip    = hote.get("ip", "unknown")
        ports = propager_versions_smb(hote.get("ports", []))

        print(f"\n[{Y}*{W}] Cible identifiée : {G}{BOLD}{ip}{W}")
        print(f"{C}" + "-" * 85 + f"{W}")

        header = f"{'PORT':<8} {'SERVICE':<15} {'PRODUIT':<20} {'MODULE METASPLOIT':<35} {'CONF.'}"
        print(f"{BOLD}{header}{W}")
        print(f"{C}" + "-" * 85 + f"{W}")

        for port_info in ports:
            if port_info.get("state") != "open":
                continue

            port             = port_info.get("port")
            service          = port_info.get("service_nmap", {}).get("name") or "unknown"
            version_detectee = port_info.get("version_detectee") or ""

            produit = extraire_produit_dynamique(version_detectee, service)

            if port in [139, 445] and service in ["netbios-ssn", "microsoft-ds"]:
                produit = "samba"

            res = rechercher_module_pour_port(client, port, service, produit)

            if res:
                res.update({
                    "ip": ip,
                    "port": port,
                    "service": service,
                    "version": version_detectee,
                    "produit_extrait": produit
                })
                plan_audit.append(res)

                conf_val     = res['score_confiance']
                color_conf   = G if conf_val >= 90 else Y
                conf_str     = f"{color_conf}{conf_val}%{W}"
                module_color = G if conf_val >= 90 else W
                print(f"{port:<8} {service[:15]:<15} {produit[:20]:<20} {module_color}{res['module_msf']:<35}{W} {conf_str}")
            else:
                print(f"{port:<8} {service[:15]:<15} {produit[:20]:<20} {Y}{'aucun module trouvé':<35}{W}")

    with open("rapport_vulnerabilites.json", "w", encoding="utf-8") as f:
        json.dump(plan_audit, f, indent=4, ensure_ascii=False)

    print(f"\n{C}" + "-" * 80)
    print(f"[{G}SUCCÈS{W}] Triage terminé. {BOLD}{len(plan_audit)}{W} vecteurs d'attaque identifiés.")
    print(f"{C}" + "-" * 80 + f"{W}\n")

if __name__ == "__main__":
    main()
