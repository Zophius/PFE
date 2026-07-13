import os
import time
from stable_baselines3 import PPO
from red_env import RedAgentEnv

G    = '\033[92m'
Y    = '\033[93m'
R    = '\033[91m'
B    = '\033[94m'
C    = '\033[96m'
W    = '\033[0m'
BOLD = '\033[1m'

TARGET_IP       = "192.168.56.107"
DICTIONARY_PATH = os.environ.get("WORDLIST_PATH", "/home/vold/Desktop/meow.txt")
MODEL_PATH      = "models/final_ppo_red_agent.zip"

ACTION_MAP = {
    0:  "SCAN NMAP (Furtif - Niveau 2)",
    1:  "SCAN NMAP (Agressif - Niveau 5)",
    2:  "ÉNUMÉRATION SMB (Furtive - rpcclient)",
    3:  "ÉNUMÉRATION SMB (Équilibrée - smbclient)",
    4:  "ÉNUMÉRATION SMB (Agressive - enum4linux)",
    5:  "ÉNUMÉRATION WEB DIRB",
    6:  "BRUTEFORCE SSH HYDRA",
    7:  "BRUTEFORCE FTP HYDRA",
    8:  "BRUTEFORCE TELNET HYDRA",
    9:  "RECHERCHE CVE SEARCHSPLOIT (Attack Planner)",
    10: "EXPLOITATION METASPLOIT (MSF Verif)",
    11: "RETRAIT (ABANDON TACTIQUE)",
    12: "ÉVASION DHCP (Renouvellement IP)",
    13: "SCAN NMAP (UDP - nmap_udp)",
    14: "ÉNUMÉRATION SMTP",
}

# Labels for the live status display
PHASE_NAMES   = ["nmap_stealth", "nmap_aggr", "smb_stealth", "smb_bal", "smb_aggr", "dirb", "ssh", "ftp", "telnet", "searchsploit", "metasploit", "retreat", "evasion", "nmap_udp", "smtp_enum"]
SERVICE_NAMES = ["ftp", "ssh", "http", "telnet", "smb", "smtp"]
SUCCESS_NAMES = ["cve", "ssh_cred", "ftp_cred", "telnet_cred", "endpoints", "smb_users", "smb_shares", "shell", "smtp_users"]


def banner():
    print(f"\n{C}" + "─" * 80)
    print(f"{B}{BOLD}      [R.E.D] AGENT AUTONOME — EN DIRECT{W}")
    print(f"{C}      Observation : Dict | Actions : 15")
    print(f"{C}" + "─" * 80 + f"{W}\n")


def print_obs(obs):
    ph = obs["phase_flags"]
    sv = obs["service_flags"]
    su = obs["success_flags"]
    sc = obs["scan_counts"]

    attempted  = [n for n, v in zip(PHASE_NAMES,   ph) if v]
    open_svc   = [n for n, v in zip(SERVICE_NAMES, sv) if v]
    successes  = [n for n, v in zip(SUCCESS_NAMES, su) if v]
    ban_status = f"{R}BANNI{W}" if obs.get("is_banned", [0])[0] == 1 else f"{G}OK{W}"

    print(f"    Ports trouvés  : {G}{sc[0]}{W}  |  Services distincts : {G}{sc[1]}{W}")
    print(f"    Services ouverts: {C}{open_svc or '—'}{W}")
    print(f"    Phases tentées  : {Y}{attempted or '—'}{W}")
    print(f"    Succès         : {G}{successes or '—'}{W}")
    print(f"    Statut Ban     : {ban_status}")


def main():
    banner()

    if not os.path.exists(MODEL_PATH):
        print(f"[{R}ERR{W}] Modèle introuvable à '{MODEL_PATH}'.")
        print(f"      Exécutez train_red_agent.py d'abord, puis réessayez.")
        return

    print(f"[{Y}*{W}] Chargement des poids entraînés depuis: {MODEL_PATH}")
    model = PPO.load(MODEL_PATH)

    print(f"[{Y}*{W}] Montage de l'environnement en direct contre {TARGET_IP} (mode réel)...")
    env = RedAgentEnv(
        target_ip=TARGET_IP,
        wordlist_path=DICTIONARY_PATH,
        training_mode=False
    )

    obs, _ = env.reset()
    terminated = truncated = False
    total_reward = 0
    step = 0

    last_obs_str  = None
    stuck_counter = 0

    time.sleep(1)

    while not (terminated or truncated):
        step += 1

        current_obs_str = str(obs)
        if current_obs_str == last_obs_str:
            stuck_counter += 1
        else:
            stuck_counter = 0
        last_obs_str = current_obs_str

        # Fall back to non-deterministic sampling after 2 stuck turns
        is_deterministic = (stuck_counter < 2)

        dist = model.policy.get_distribution(model.policy.obs_to_tensor(obs)[0])
        action_probs = dist.distribution.probs.detach().cpu().numpy()[0]

        ph       = obs["phase_flags"]
        sv       = obs["service_flags"]
        su       = obs["success_flags"]
        is_banned = obs.get("is_banned", [0])[0] == 1

        num_actions = len(action_probs)

        for a in range(num_actions):
            if is_banned:
                if a not in [11, 12]:
                    action_probs[a] = 0.0
            else:
                if a == 12:
                    action_probs[a] = 0.0

                if a < len(ph) and ph[a] == 1:
                    action_probs[a] = 0.0

                if a in [2, 3, 4] and sv[4] == 0:
                    action_probs[a] = 0.0
                if a == 5 and sv[2] == 0:
                    action_probs[a] = 0.0
                if a == 6 and sv[1] == 0:
                    action_probs[a] = 0.0
                if a == 7 and sv[0] == 0:
                    action_probs[a] = 0.0
                if a == 8 and sv[3] == 0:
                    action_probs[a] = 0.0
                if a == 10 and su[0] == 0:
                    action_probs[a] = 0.0
                if a == 14 and sv[5] == 0:
                    action_probs[a] = 0.0

                if a in [2, 3, 4] and any(ph[2:5]):
                    action_probs[a] = 0.0
                if a in [0, 1] and any(ph[0:2]):
                    action_probs[a] = 0.0

        prob_sum = action_probs.sum()
        if prob_sum > 0:
            action_probs /= prob_sum

            if is_deterministic:
                import numpy as np
                action = int(np.argmax(action_probs))
            else:
                import numpy as np
                action = int(np.random.choice(num_actions, p=action_probs))
        else:
            # Fallback when everything is masked
            action, _ = model.predict(obs, deterministic=is_deterministic)
            action = int(action)

        print(f"{C}{'─' * 80}{W}")
        mode_str = f"{G}DÉTERMINISTE{W}" if is_deterministic else f"{Y}EXPLORATOIRE/ALÉATOIRE{W}"
        print(f"[{B}ÉTAPE {step:>2}{W}]  Action {action:>2}: {BOLD}{ACTION_MAP.get(action, 'UNKNOWN')}{W} [{mode_str}]")
        print(f"{C}{'─' * 80}{W}")

        obs, reward, terminated, truncated, info = env.step(action)
        total_reward += reward

        print_obs(obs)

        if info.get("msg"):
            print(f"\n    {info['msg']}")

        print(f"    [{G}→{W}] Récompense étape: {reward:+}  |  Cumul: {total_reward}")
        print()

    print(f"{C}{'─' * 80}{W}")
    if terminated and total_reward > 0:
        print(f"[{G}✅ SUCCÈS{W}] CHAÎNE D'ATTAQUE COMPLÉTÉE — CIBLE ENTIÈREMENT COMPROMISE (PERSISTANCE ACTIVE)")
    elif terminated:
        print(f"[{Y}~ ABANDON{W}] OPÉRATION TERMINÉE (retrait ou chaîne partielle)")
    else:
        print(f"[{R}✗ ÉCHEC{W}] TRONQUÉ — étapes max atteintes sans compléter la chaîne")

    print(f"[{B}*{W}] Étapes totales: {step}  |  Score final: {total_reward}")
    print(f"{C}{'─' * 80}{W}")


if __name__ == "__main__":
    main()
