#!/usr/bin/env python3

import socket
import time
import json
import os
from typing import Dict, List

TIMEOUT     = 8
OUTPUT_FILE = "smtp_enum.json"

DEFAULT_USERS = [
    "admin", "root", "postmaster", "webmaster", "hostmaster", "abuse",
    "test", "guest", "info", "sales", "support", "marketing", "www",
    "ftp", "mail", "news", "uucp", "operator", "bin", "daemon",
    "backup", "manager", "service", "user", "administrator", "oracle",
    "postgres", "mysql", "nagios", "monitor", "helpdesk", "noc", "security"
]


def _smtp_connect(target_ip: str, port: int, timeout: int = TIMEOUT):
    """Open TCP connection to the SMTP server and read the banner."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((target_ip, port))
        banner = s.recv(1024).decode(errors="ignore").strip()
        return s, banner
    except Exception as e:
        return None, str(e)


def _send_cmd(s: socket.socket, cmd: str) -> str:
    try:
        s.send(f"{cmd}\r\n".encode())
        time.sleep(0.3)
        resp = s.recv(1024).decode(errors="ignore").strip()
        return resp
    except Exception as e:
        return str(e)


def _is_success_vrfy(resp: str) -> bool:
    """250 or 252 = user exists (or server accepts the message)."""
    return resp.startswith("250") or resp.startswith("252")


def _is_success_rcpt(resp: str) -> bool:
    """250 or 251 = recipient accepted."""
    return resp.startswith("250") or resp.startswith("251")


def _is_rejected(resp: str) -> bool:
    return resp.startswith("550")


def smtp_enum_rl(target_ip: str, port: int = 25, mode: str = "balanced",
                 user_list: List[str] = None) -> Dict:
    """
    Modes:
      stealth    — delay 2.0s, 10 users max, detectability 0.10
      balanced   — delay 0.5s, 20 users max, detectability 0.15
      aggressive — delay 0.0s, all users,    detectability 0.40
    """
    configs = {
        "stealth":    {"delay": 2.0, "max_users": 10,  "detectabilite": 0.10, "label": "FURTIF"},
        "balanced":   {"delay": 0.5, "max_users": 20,  "detectabilite": 0.15, "label": "ÉQUILIBRÉ"},
        "aggressive": {"delay": 0.0, "max_users": 999, "detectabilite": 0.40, "label": "AGRESSIF"},
    }
    cfg   = configs.get(mode, configs["balanced"])
    users = (user_list or DEFAULT_USERS)[:cfg["max_users"]]

    print(f"\n[SMTP] {'='*45}")
    print(f"[SMTP] Cible        : {target_ip}:{port}")
    print(f"[SMTP] Mode         : {cfg['label']}")
    print(f"[SMTP] Users testés : {len(users)}")
    print(f"[SMTP] Détectabilité: {cfg['detectabilite']}")
    print(f"[SMTP] {'='*45}")

    debut = time.time()

    s, banner = _smtp_connect(target_ip, port)
    if not s:
        print(f"[SMTP] ❌ Connexion échouée : {banner}")
        return _resultat_vide(target_ip, port, mode, cfg, "connection_failed", time.time() - debut)

    print(f"[SMTP] Banner : {banner[:100]}")

    test_vrfy     = _send_cmd(s, "VRFY root")
    supports_vrfy = not test_vrfy.startswith("502")

    test_expn     = _send_cmd(s, "EXPN root")
    supports_expn = not test_expn.startswith("502")

    print(f"[SMTP] VRFY support : {'Oui' if supports_vrfy else 'Non/Indéterminé'}")
    print(f"[SMTP] EXPN support : {'Oui' if supports_expn else 'Non'}")

    verified_users = []
    methods_used   = []

    if supports_vrfy:
        methods_used.append("VRFY")
        for user in users:
            resp = _send_cmd(s, f"VRFY {user}")
            if _is_success_vrfy(resp):
                verified_users.append({"user": user, "method": "VRFY", "response": resp[:120]})
                print(f"[SMTP] ✅ VRFY {user}")
            if cfg["delay"] > 0:
                time.sleep(cfg["delay"])

    if supports_expn and len(verified_users) < 3:
        methods_used.append("EXPN")
        for user in users:
            if any(u["user"] == user for u in verified_users):
                continue
            resp = _send_cmd(s, f"EXPN {user}")
            if _is_success_vrfy(resp):
                verified_users.append({"user": user, "method": "EXPN", "response": resp[:120]})
                print(f"[SMTP] ✅ EXPN {user}")
            if cfg["delay"] > 0:
                time.sleep(cfg["delay"])

    if len(verified_users) < 3:
        methods_used.append("RCPT_TO")
        _send_cmd(s, "MAIL FROM:<test@localhost>")
        for user in users[:min(len(users), 15)]:
            if any(u["user"] == user for u in verified_users):
                continue
            resp = _send_cmd(s, f"RCPT TO:<{user}@localhost>")
            if _is_success_rcpt(resp):
                verified_users.append({"user": user, "method": "RCPT_TO", "response": resp[:120]})
                print(f"[SMTP] ✅ RCPT TO {user}")
            if cfg["delay"] > 0:
                time.sleep(cfg["delay"])

    try:
        _send_cmd(s, "QUIT")
        s.close()
    except Exception:
        pass

    duree    = round(time.time() - debut, 1)
    nb_users = len(verified_users)

    score  = min(100, nb_users * 15 + 20)
    reward = -10 + nb_users * 20
    if nb_users >= 5:
        reward += 30
    if nb_users >= 10:
        reward += 50

    print(f"\n[SMTP] Résumé :")
    print(f"  Users vérifiés : {nb_users}")
    print(f"  Méthodes       : {methods_used}")
    print(f"  Temps          : {duree}s")
    print(f"  Score RL       : {score}/100")

    if verified_users:
        print(f"\n[SMTP] Utilisateurs trouvés (échantillon) :")
        for u in verified_users[:10]:
            print(f"  - {u['user']} ({u['method']})")
        if nb_users > 10:
            print(f"  ... et {nb_users - 10} autres")

    result = {
        "target": target_ip,
        "port": port,
        "mode": mode,
        "duree": duree,
        "succes": nb_users > 0,
        "banner": banner[:200],
        "methods": methods_used,
        "verified_users": verified_users,
        "nb_users": nb_users,
        "detectabilite": cfg["detectabilite"],
        "features_rl": {
            "reward_brute": reward,
            "score": score,
            "nb_users": nb_users,
            "detectabilite": cfg["detectabilite"]
        },
        "erreur": None
    }

    _save_result(result)

    if verified_users:
        wordlist_path = "/home/vold/Desktop/meow.txt"
        try:
            existing_users = set()
            if os.path.exists(wordlist_path):
                with open(wordlist_path, "r") as f:
                    existing_users = set(line.strip() for line in f if line.strip())

            new_users = [u["user"] for u in verified_users if u["user"] not in existing_users]

            if new_users:
                with open(wordlist_path, "a") as f:
                    for u in new_users:
                        f.write(f"{u}\n")
                print(f"[SMTP] {len(new_users)} nouveaux utilisateurs ajoutés à {wordlist_path}")
        except Exception as e:
            print(f"[SMTP] Erreur d'écriture dans la wordlist : {e}")

    return result


def _save_result(result: Dict):
    """Cumulative save — replaces prior entry for the same target:port."""
    results = []
    if os.path.exists(OUTPUT_FILE):
        with open(OUTPUT_FILE, "r") as f:
            try:
                results = json.load(f)
            except Exception:
                pass
    results = [
        r for r in results
        if not (r.get("target") == result.get("target") and r.get("port") == result.get("port"))
    ]
    results.append(result)
    with open(OUTPUT_FILE, "w") as f:
        json.dump(results, f, indent=4, ensure_ascii=False)
    print(f"[SMTP] Résultats sauvegardés → {OUTPUT_FILE}")


def _resultat_vide(target, port, mode, config, erreur, duree):
    return {
        "target": target,
        "port": port,
        "mode": mode,
        "duree": round(duree, 1),
        "succes": False,
        "banner": None,
        "methods": [],
        "verified_users": [],
        "nb_users": 0,
        "detectabilite": config["detectabilite"],
        "features_rl": {
            "reward_brute": -30,
            "score": 0,
            "nb_users": 0,
            "detectabilite": config["detectabilite"]
        },
        "erreur": erreur
    }


if __name__ == "__main__":
    TARGET = "192.168.56.107"
    for m in ["stealth", "balanced", "aggressive"]:
        print(f"\n--- Test mode : {m} ---")
        res = smtp_enum_rl(TARGET, mode=m)
        print(json.dumps(res["features_rl"], indent=2))
