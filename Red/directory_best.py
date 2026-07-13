#!/usr/bin/env python3
import subprocess
import re
import json
import time
import os

CONFIG = {
    "wordlist": "/usr/share/wordlists/dirb/common.txt",
    "timeout": 60,
    "detectabilite": 0.20,
    "label": "HTTP_ENUM"
}

INTERESTING_KEYWORDS = [
    'admin', 'login', 'phpmyadmin', 'upload', 'backup',
    'config', 'test', 'dav', 'cgi-bin', 'shell', 'setup',
    'install', 'wp-', 'sql', 'db', 'database', 'backdoor'
]

CRITICAL_KEYWORDS = ['phpmyadmin', 'setup', 'config', 'backup', 'dav', 'cgi-bin']


def dirb_scan_rl(target_ip, port=80, protocol="http", extra_args=None):
    wordlist      = CONFIG["wordlist"]
    timeout       = CONFIG["timeout"]
    detectabilite = CONFIG["detectabilite"]

    if not os.path.exists(wordlist):
        print(f"[DIRB] Wordlist introuvable : {wordlist}")
        return _resultat_vide(target_ip, port, "wordlist_not_found", 0)

    if extra_args is None:
        extra_args = ["-S"]

    url = f"{protocol}://{target_ip}:{port}/"

    print(f"\n[DIRB] ==========================================")
    print(f"[DIRB] Cible        : {url}")
    print(f"[DIRB] Wordlist     : {os.path.basename(wordlist)}")
    print(f"[DIRB] Détectabilité: {detectabilite}")
    print(f"[DIRB] Timeout      : {timeout}s")
    print(f"[DIRB] ==========================================")

    debut   = time.time()
    command = ["dirb", url, wordlist] + extra_args
    print(f"[DIRB] Commande : {' '.join(command)}")

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout
        )
        raw_output = (result.stdout or "") + (result.stderr or "")

    except subprocess.TimeoutExpired:
        print("[DIRB] Timeout dépassé")
        return _resultat_vide(target_ip, port, "timeout", time.time() - debut)
    except FileNotFoundError:
        print("[ERREUR] Dirb introuvable. sudo apt install dirb")
        return _resultat_vide(target_ip, port, "dirb_not_found", time.time() - debut)
    except Exception as e:
        print(f"[ERREUR] {e}")
        return _resultat_vide(target_ip, port, str(e), time.time() - debut)

    found_endpoints = []

    dir_pattern  = r"==>\s*DIRECTORY:\s*(https?://\S+)"
    file_pattern = r"\+\s*(https?://\S+)\s*\(CODE:(\d+)"
    alt_pattern  = r"(https?://[^\s]+)\s*\(CODE:(\d+)\|SIZE:(\d+)\)"

    for line in raw_output.splitlines():
        dir_match = re.search(dir_pattern, line)
        if dir_match:
            found_endpoints.append({"url": dir_match.group(1), "type": "directory", "code": None})
            continue

        file_match = re.search(file_pattern, line)
        if file_match:
            found_endpoints.append({"url": file_match.group(1), "type": "file", "code": int(file_match.group(2))})
            continue

        alt_match = re.search(alt_pattern, line)
        if alt_match:
            found_endpoints.append({"url": alt_match.group(1), "type": "file", "code": int(alt_match.group(2))})

    seen             = set()
    unique_endpoints = []
    for ep in found_endpoints:
        if ep['url'] not in seen:
            seen.add(ep['url'])
            unique_endpoints.append(ep)

    nb_endpoints         = len(unique_endpoints)
    duree                = round(time.time() - debut, 1)
    interesting_endpoints = [ep for ep in unique_endpoints if any(kw in ep['url'].lower() for kw in INTERESTING_KEYWORDS)]
    critical_endpoints    = [ep for ep in unique_endpoints if any(kw in ep['url'].lower() for kw in CRITICAL_KEYWORDS)]
    critical_found        = len(critical_endpoints) > 0

    score = 0
    if nb_endpoints > 0:
        score = 40 + nb_endpoints * 3 + len(interesting_endpoints) * 8
        if critical_found:
            score += 15
        if nb_endpoints > 50 and duree < 30:
            score += 10
    score = min(100, score)

    reward_brute = nb_endpoints * 25 + len(interesting_endpoints) * 60
    if critical_found:
        reward_brute += 200

    succes = nb_endpoints > 0

    print(f"\n[DIRB] Résumé :")
    print(f"  Endpoints       : {nb_endpoints} trouvé(s)")
    print(f"  Intéressants    : {len(interesting_endpoints)}")
    print(f"  Critiques       : {len(critical_endpoints)}")
    print(f"  Succès          : {succes}")
    print(f"  Temps           : {duree}s")
    print(f"  Score RL        : {score}/100")
    print(f"  Reward brute    : {reward_brute}")

    if critical_endpoints:
        print(f"\n[DIRB] ⚠️ Endpoints CRITIQUES :")
        for ep in critical_endpoints:
            code_str = f" (CODE:{ep['code']})" if ep['code'] else ""
            print(f"  - {ep['url']}{code_str}")

    if interesting_endpoints:
        print(f"\n[DIRB] Endpoints intéressants (échantillon) :")
        for ep in interesting_endpoints[:10]:
            code_str = f" (CODE:{ep['code']})" if ep['code'] else ""
            print(f"  - {ep['url']}{code_str}")
        if len(interesting_endpoints) > 10:
            print(f"  ... et {len(interesting_endpoints) - 10} autres")

    return {
        "target": target_ip,
        "port": port,
        "protocol": protocol,
        "duree": duree,
        "succes": succes,
        "nb_endpoints": nb_endpoints,
        "endpoints": unique_endpoints,
        "interesting_endpoints": interesting_endpoints,
        "critical_endpoints": critical_endpoints,
        "critical_found": critical_found,
        "detectabilite": detectabilite,
        "features_rl": {
            "reward_brute": reward_brute,
            "score": score,
            "nb_endpoints": nb_endpoints,
            "nb_interesting": len(interesting_endpoints),
            "nb_critical": len(critical_endpoints),
            "critical_found": critical_found,
            "detectabilite": detectabilite
        },
        "erreur": None
    }


def _resultat_vide(target, port, erreur, duree):
    """Returns an empty result structure on error."""
    return {
        "target": target,
        "port": port,
        "duree": round(duree, 1) if duree else 0,
        "succes": False,
        "nb_endpoints": 0,
        "endpoints": [],
        "interesting_endpoints": [],
        "critical_endpoints": [],
        "critical_found": False,
        "detectabilite": CONFIG["detectabilite"],
        "features_rl": {
            "reward_brute": -50,
            "score": 0,
            "nb_endpoints": 0,
            "nb_interesting": 0,
            "nb_critical": 0,
            "critical_found": False,
            "detectabilite": CONFIG["detectabilite"]
        },
        "erreur": erreur
    }


def dirb_attack(target_ip, port=80, protocol="http", wordlist=None, extra_args=None):
    return dirb_scan_rl(target_ip, port, protocol, extra_args)


if __name__ == "__main__":
    TARGET = "192.168.100.12"
    PORT   = 80

    print("\n[TEST] Test Dirb RL-Ready (Version Optimisée)\n")
    print(f"[CONFIG] Wordlist : {os.path.basename(CONFIG['wordlist'])}")
    print(f"[CONFIG] Timeout  : {CONFIG['timeout']}s")
    print(f"[CONFIG] Détectabilité : {CONFIG['detectabilite']}\n")

    result = dirb_scan_rl(TARGET, PORT)

    print("\n[Résultat JSON complet] :")
    print(json.dumps(result['features_rl'], indent=2))

    with open("resultats_dirb.json", "w") as f:
        json.dump(result, f, indent=4)
    print("\n[TEST] Résultats sauvegardés → resultats_dirb.json")
