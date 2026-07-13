#!/usr/bin/env python3
import subprocess

def get_local_ip():
    try:
        resultat = subprocess.run(
            ["hostname", "-I"], text=True, check=True, capture_output=True
        )
        return resultat.stdout.strip().split()[0]
    except Exception as e:
        print(f"[ERREUR] get_local_ip impossible : {e}")
        return None

def detecter_reseau_local():
    ip = get_local_ip()
    if ip:
        plage_reseau = ip.rsplit('.', 1)[0] + ".0/24"
        return plage_reseau
    return None

if __name__ == "__main__":
    reseau = detecter_reseau_local()
    if reseau:
        print(f"[OK] Réseau cible détecté : {reseau}")
        print(f"[INFO] Ce réseau sera utilisé comme périmètre d'audit.")
    else:
        print("[ERREUR] Impossible de déterminer le réseau local.")
        print("[CONSEIL] Vérifiez que votre interface réseau est active.")
