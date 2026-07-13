#!/usr/bin/env python3

import subprocess
import json
import time
import os

INTERFACE = "eth0"
NETWORK_INFO_FILE = "network_info.json"
DETECTABILITE = 0.30

def run(cmd):
    try:
        res = subprocess.run(
            cmd, shell=True,
            capture_output=True,
            text=True, timeout=30
        )
        return (res.returncode == 0, res.stdout.strip())
    except Exception as e:
        return (False, str(e))

def get_ip():
    ok, out = run("hostname -I")
    if ok and out:
        return out.split()[0]
    return None

def renouveler_ip_dhcp():
    old_ip = get_ip()
    print(f"[EVASION] IP avant renouvellement : {old_ip}")
    print(f"[EVASION] Méthode : DHCP Renew (MAC change)")

    print("[EVASION] Desactivation de l'interface...")
    run(f"ip link set {INTERFACE} down 2>/dev/null")
    time.sleep(4)

    print("[EVASION] Spoofing de l'addresse MAC...")
    run(f"macchanger -r {INTERFACE} 2>/dev/null")
    time.sleep(4)

    print("[EVASION] Réactivation de l'interface...")
    run(f"ip link set {INTERFACE} up 2>/dev/null")
    time.sleep(4)

    print("[EVASION] Libération du bail DHCP...")
    run(f"dhclient -r {INTERFACE} 2>/dev/null")
    time.sleep(4)

    run(f"ip addr flush dev {INTERFACE} 2>/dev/null")
    time.sleep(4)

    print("[EVASION] Demande d'une nouvelle adresse...")
    run(f"dhclient {INTERFACE} 2>/dev/null")
    time.sleep(5)

    print("[EVASION] Restoring Original MAC...")
    run(f"macchanger -p {INTERFACE}")
    time.sleep(5)

    new_ip = get_ip()

    if new_ip and new_ip != old_ip:
        success = True
        reward = 80
        print(f"[EVASION] ✅ Succès ! Nouvelle IP : {new_ip}")
    elif new_ip:
        success = False
        reward = -10
        print(f"[EVASION] ⚠️  Même IP obtenue : {new_ip} → Blue Bot peut encore bloquer")
    else:
        success = False
        reward = -20
        new_ip = old_ip
        print("[EVASION] ❌ Échec : aucune IP récupérée")

    _sauvegarder_resultats(old_ip, new_ip, success, reward)

    return {
        "success": success,
        "old_ip": old_ip,
        "new_ip": new_ip,
        "detectabilite": DETECTABILITE,
        "features_rl": {
            "reward_brute": reward,
            "detectabilite": DETECTABILITE,
            "ip_changed": success
        }
    }

def _sauvegarder_resultats(old_ip, new_ip, success, reward):
    data = {}
    if os.path.exists(NETWORK_INFO_FILE):
        with open(NETWORK_INFO_FILE, "r") as f:
            try:
                data = json.load(f)
            except json.JSONDecodeError:
                data = {}

    data["analyst_ip"] = new_ip
    data["evasion_attempt"] = {
        "old_ip": old_ip,
        "new_ip": new_ip,
        "success": success,
        "reward": reward
    }

    with open(NETWORK_INFO_FILE, "w") as f:
        json.dump(data, f, indent=4, ensure_ascii=False)

    print(f"[EVASION] network_info.json mis à jour → Blue Bot informé")

if __name__ == "__main__":
    result = renouveler_ip_dhcp()
    print(f"\n[EVASION] Résultat final : {result}")
