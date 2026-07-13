#!/usr/bin/env python3

import subprocess
import re
import json
import os
import time

# Prevents interactive password prompts from blocking execution
os.environ["SMBCLIENT_PWD"] = ""
os.environ["PASS"] = ""
os.environ["DEBIAN_FRONTEND"] = "noninteractive"


MODES = {
    "stealth": {
        "outil": "rpcclient",
        "timeout": 30,
        "label": "FURTIF (rpcclient)",
        "detectabilite": 0.15,
        "description": "Utilisateurs uniquement, ultra-rapide"
    },
    "balanced": {
        "outil": "smbclient",
        "timeout": 30,
        "label": "NORMAL (smbclient)",
        "detectabilite": 0.35,
        "description": "Partages uniquement, rapide"
    },
    "aggressive": {
        "outil": "enum4linux",
        "timeout": 120,
        "label": "AGRESSIF (enum4linux)",
        "detectabilite": 0.75,
        "description": "Full scan (Users + Shares + OS + Policy)"
    }
}

def choisir_mode(features_pre_scan=None):
    if not features_pre_scan:
        return "balanced"

    if features_pre_scan.get("ids_detected"):
        return "stealth"

    if features_pre_scan.get("port_445_open") and not features_pre_scan.get("ids_detected"):
        return "aggressive"

    if features_pre_scan.get("latence_elevee"):
        return "stealth"

    return "balanced"

def _enum_rpcclient(ip):
    """Stealth enumeration: users only via rpcclient."""
    utilisateurs = []

    try:
        cmd = ["rpcclient", "-U", "", "-N", ip, "-c", "enumdomusers"]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=20)

        if res.returncode == 0:
            utilisateurs = re.findall(r"user:\[(\w+)\]", res.stdout)
    except Exception as e:
        print(f"[RPC] Erreur : {e}")

    return {
        "utilisateurs": list(set(utilisateurs)),
        "partages": [],
        "partages_anonymes": [],
        "os_detecte": None,
        "password_min": None
    }


def _enum_smbclient(ip):
    partages          = []
    partages_anonymes = []

    try:
        cmd = ["smbclient", "-L", ip, "-N"]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=20)

        if res.returncode == 0:
            partages = re.findall(r"^\s+(\w+)\s+Disk", res.stdout, re.MULTILINE)

            for share in partages:
                try:
                    test = subprocess.run(
                        ["smbclient", f"//{ip}/{share}", "-N", "-c", "ls"],
                        capture_output=True, text=True, timeout=5
                    )
                    if test.returncode == 0:
                        partages_anonymes.append(share)
                        print(f"[SMB] Accès anonyme : {share}")
                except:
                    pass
    except Exception as e:
        print(f"[SMB] Erreur : {e}")

    return {
        "utilisateurs": [],
        "partages": partages,
        "partages_anonymes": partages_anonymes,
        "os_detecte": None,
        "password_min": None
    }

def _enum_enum4linux(ip, timeout=120):
    """Aggressive enumeration: full scan via enum4linux."""
    utilisateurs      = []
    partages          = []
    partages_anonymes = []
    os_detecte        = None
    password_min      = None

    try:
        cmd_str = f"echo '' | script -q -c 'enum4linux -a -n {ip}' /dev/null"
        res     = subprocess.run(cmd_str, shell=True, capture_output=True,
                                 text=True, timeout=timeout)
        sortie  = res.stdout

        utilisateurs = list(set(re.findall(
            r"user:\[(\w+)\]\s+rid:\[0x[\da-fA-F]+\]", sortie
        )))

        partages = list(set(re.findall(
            r"^\s+(\w+)\s+(?:Disk|IPC|Printer)", sortie, re.MULTILINE
        )))

        for share in partages:
            try:
                test = subprocess.run(
                    ["smbclient", f"//{ip}/{share}", "-N", "-c", "ls"],
                    capture_output=True, text=True, timeout=5
                )
                if test.returncode == 0:
                    partages_anonymes.append(share)
                    print(f"[ENUM4] Accès anonyme : {share}")
            except:
                pass

        match_pw = re.search(r"Minimum password length:\s+(\d+)", sortie)
        if match_pw:
            password_min = int(match_pw.group(1))

        match_os = re.search(r"\((Samba [^)]+)\)", sortie)
        if match_os:
            os_detecte = match_os.group(1)

    except subprocess.TimeoutExpired:
        print("[ENUM4] Timeout dépassé")
    except Exception as e:
        print(f"[ENUM4] Erreur : {e}")

    return {
        "utilisateurs": utilisateurs,
        "partages": partages,
        "partages_anonymes": partages_anonymes,
        "os_detecte": os_detecte,
        "password_min": password_min
    }

def enum_smb(ip, mode="auto", features_pre_scan=None):
    if mode == "auto":
        mode = choisir_mode(features_pre_scan)

    config = MODES.get(mode, MODES["balanced"])

    print(f"\n[ENUM_SMB] ==========================================")
    print(f"[ENUM_SMB] Cible       : {ip}")
    print(f"[ENUM_SMB] Stratégie   : {config['label']}")
    print(f"[ENUM_SMB] Description : {config['description']}")
    print(f"[ENUM_SMB] Détectabilité : {config['detectabilite']}")
    print(f"[ENUM_SMB] ==========================================")

    debut = time.time()
    outil = config['outil']

    if outil == "rpcclient":
        result = _enum_rpcclient(ip)
    elif outil == "smbclient":
        result = _enum_smbclient(ip)
    elif outil == "enum4linux":
        result = _enum_enum4linux(ip, timeout=config['timeout'])
    else:
        return _resultat_vide(ip, f"Outil inconnu : {outil}")

    utilisateurs      = result['utilisateurs']
    partages          = result['partages']
    partages_anonymes = result['partages_anonymes']

    # Filter out standard system accounts that aren't useful attack targets
    comptes_systeme = {
        "nobody", "daemon", "bin", "sys", "sync", "games",
        "man", "lp", "mail", "news", "uucp", "proxy",
        "www-data", "backup", "list", "irc", "gnats"
    }
    utilisateurs_utiles = [u for u in utilisateurs if u not in comptes_systeme]

    score = 80
    if utilisateurs_utiles:
        score += 10
    if partages_anonymes:
        score += 10
    if result['os_detecte']:
        score += 5
    if result['password_min'] is not None:
        score += 5

    if mode == "stealth":
        score -= 5
    elif mode == "aggressive":
        score += 5

    score = max(0, min(score, 100))
    duree = round(time.time() - debut, 1)

    data = {
        "ip": ip,
        "mode": mode,
        "outil": outil,
        "duree": duree,
        "detectabilite": config['detectabilite'],

        "utilisateurs": utilisateurs_utiles,
        "partages": partages,
        "partages_anonymes": partages_anonymes,
        "password_min": result['password_min'],
        "os": result['os_detecte'],

        "features_rl": {
            "nb_users": len(utilisateurs_utiles),
            "anonymous_access": len(partages_anonymes) > 0,
            "weak_policy": result['password_min'] == 0 if result['password_min'] else None,
            "confidence": score,
            "mode_utilise": mode,
            "outil_utilise": outil,
            "detectabilite": config['detectabilite']
        }
    }

    print(f"\n[ENUM_SMB] Résumé :")
    print(f"  Stratégie   : {mode}")
    print(f"  Outil       : {outil}")
    print(f"  Users       : {len(utilisateurs_utiles)} trouvé(s)")
    print(f"  Shares      : {len(partages)} trouvé(s)")
    print(f"  Anonymes    : {partages_anonymes}")
    print(f"  Score RL    : {score}/100")
    print(f"  Temps       : {duree}s")

    return data

def _resultat_vide(ip, erreur):
    return {
        "ip": ip,
        "utilisateurs": [],
        "partages": [],
        "features_rl": {
            "confidence": 0,
            "nb_users": 0,
            "anonymous_access": False
        },
        "erreur": erreur
    }


if __name__ == "__main__":
    print("\n[TEST] Lancement test enum_smb (3 stratégies réelles)\n")

    cible = "192.168.100.12"

    features_pre_scan = {
        "port_445_open": True,
        "ids_detected": False,
        "latence_elevee": False
    }

    modes_a_tester = ["stealth", "balanced", "aggressive", "auto"]
    resultats      = []

    for mode in modes_a_tester:
        print(f"\n[TEST] ===== Mode : {mode} =====")
        data = enum_smb(ip=cible, mode=mode, features_pre_scan=features_pre_scan)
        resultats.append(data)

    fichier_test = "resultats_test_enum.json"
    with open(fichier_test, "w", encoding="utf-8") as f:
        json.dump(resultats, f, indent=4, ensure_ascii=False)

    print(f"\n[TEST] Résultats sauvegardés → {fichier_test}")
    print("[TEST] Terminé.\n")
