#!/usr/bin/env python3

# python baseline_comparison.py --episodes 200
import os
import argparse
import numpy as np
from collections import defaultdict
from stable_baselines3 import PPO
from red_env import RedAgentEnv, STAGE_HARD, STAGE_EXPERT

G    = '\033[92m'
Y    = '\033[93m'
R    = '\033[91m'
B    = '\033[94m'
C    = '\033[96m'
W    = '\033[0m'
BOLD = '\033[1m'

DEFAULT_MODEL_PATH = "models/final_ppo_red_agent.zip"
DEFAULT_EPISODES   = 100
RESULTS_DIR        = "./results/"

ACTION_NAMES = {
    0: "nmap_stealth", 1: "nmap_aggr",     2: "smb_stealth",
    3: "smb_bal",      4: "smb_aggr",      5: "dirb",
    6: "ssh_brute",    7: "ftp_brute",     8: "telnet_brute",
    9: "searchsploit", 10: "metasploit",   11: "retreat",
    12: "evasion",     13: "nmap_udp",     14: "smtp_enum",
}
N_ACTIONS = len(ACTION_NAMES)


class RandomAgent:
    def __init__(self, n_actions):
        self.n_actions = n_actions

    def predict(self, obs):
        return np.random.randint(0, self.n_actions)


class RuleBasedAgent:
    """
    Priority order:
      1. Scan (always first)
      2. Searchsploit (needs scan — independent of services)
      3. SSH bruteforce (if SSH open)
      4. Metasploit (if CVE found)
      5. FTP bruteforce (if FTP open)
      6. Telnet bruteforce (if Telnet open)
      7. Dirb web enumeration (if HTTP open)
      8. Check privileges (if SSH cred or MSF shell)
      9. Retreat (nothing left to try)

    """

    def predict(self, obs):
        ph = obs["phase_flags"]
        sv = obs["service_flags"]
        su = obs["success_flags"]

        # Unpack service flags (0: ftp, 1: ssh, 2: http, 3: telnet, 4: smb, 5: smtp)
        ftp_open      = sv[0]
        ssh_open      = sv[1]
        http_open     = sv[2]
        telnet_open   = sv[3]
        smb_open      = sv[4]
        smtp_open     = sv[5]

        cve_found       = su[0]
        msf_shell       = su[7]

        if not ph[0]:
            return 0 

        if not ph[13]:
            return 13

        if not ph[9]:
            return 9

        if cve_found and not ph[10]:
            return 10

        if smtp_open and not ph[14]: return 14

        if ssh_open and not ph[6]: return 6
        if ftp_open and not ph[7]: return 7
        if telnet_open and not ph[8]: return 8
        if http_open and not ph[5]: return 5
        if smb_open and not ph[2]: return 2

        return 11


def run_episodes(agent, env_factory, n_episodes, agent_name):
    rewards          = []
    kill_chain_rates = []
    steps_list       = []
    action_totals    = defaultdict(int)

    for ep in range(n_episodes):
        env = env_factory()
        obs, _ = env.reset()
        terminated = truncated = False
        episode_reward = 0
        episode_steps  = 0
        kill_chain_done = False

        while not (terminated or truncated):
            action = agent.predict(obs)
            obs, reward, terminated, truncated, info = env.step(action)
            episode_reward += reward
            episode_steps  += 1
            action_totals[action] += 1

            if info.get("kill_chain_complete", False) or "KILL CHAIN COMPLETED" in info.get("msg", ""):
                kill_chain_done = True

        rewards.append(episode_reward)
        kill_chain_rates.append(int(kill_chain_done))
        steps_list.append(episode_steps if kill_chain_done else env.max_steps)

        if (ep + 1) % 20 == 0:
            print(f"  [{Y}{agent_name}{W}] Épisode {ep+1}/{n_episodes} "
                  f"| récompense={episode_reward:.1f} "
                  f"| chaîne_attaque={'OUI' if kill_chain_done else 'non'}")

    return {
        "agent":              agent_name,
        "mean_reward":        float(np.mean(rewards)),
        "std_reward":         float(np.std(rewards)),
        "kill_chain_rate":    float(np.mean(kill_chain_rates)),
        "mean_steps":         float(np.mean(steps_list)),
        "std_steps":          float(np.std(steps_list)),
        "action_totals":      dict(action_totals),
        "raw_rewards":        rewards,
    }


def print_summary(results_list):
    col = 22
    print(f"\n{C}" + "─" * 80 + f"{W}")
    print(f"{BOLD}  RÉSULTATS DE COMPARAISON DE RÉFÉRENCE{W}")
    print(f"{C}" + "─" * 80 + f"{W}")
    header = f"{'Métrique':<28}" + "".join(f"{r['agent']:>{col}}" for r in results_list)
    print(f"{B}{header}{W}")
    print(f"{C}" + "─" * 80 + f"{W}")

    metrics = [
        ("Récompense Moyenne",          lambda r: f"{r['mean_reward']:>+.1f}"),
        ("Écart Type Récompense",           lambda r: f"{r['std_reward']:>.1f}"),
        ("Taux Succès (Chaîne)",      lambda r: f"{r['kill_chain_rate']*100:>.1f}%"),
        ("Étapes Moyennes",           lambda r: f"{r['mean_steps']:>.1f}"),
        ("Écart Type Étapes",            lambda r: f"{r['std_steps']:>.1f}"),
    ]

    for label, fmt in metrics:
        row = f"{label:<28}" + "".join(f"{fmt(r):>{col}}" for r in results_list)
        print(row)

    print(f"{C}" + "─" * 80 + f"{W}")
    print(f"\n{BOLD}  TOP 5 ACTIONS PAR AGENT{W}")
    print(f"{C}" + "─" * 80 + f"{W}")
    for r in results_list:
        totals = r["action_totals"]
        sorted_actions = sorted(totals.items(), key=lambda x: x[1], reverse=True)[:5]
        print(f"\n  {Y}{r['agent']}:{W}")
        for action_id, count in sorted_actions:
            name = ACTION_NAMES.get(action_id, f"action_{action_id}")
            print(f"    {name:<30} {count:>5} fois")

    print(f"\n{C}" + "─" * 80 + f"{W}")


def main():
    parser = argparse.ArgumentParser(description="Compare PPO vs Rule-Based vs Random agents")
    parser.add_argument("--model",    default=DEFAULT_MODEL_PATH, help="Path to trained PPO .zip")
    parser.add_argument("--episodes", type=int, default=DEFAULT_EPISODES, help="Episodes per agent")
    parser.add_argument("--stage",    type=int, default=STAGE_EXPERT, choices=[1, 2, 3, 4],
                        help="Curriculum stage to evaluate on (1=Easy, 2=Medium, 3=Hard, 4=Expert)")
    parser.add_argument("--deterministic", action="store_true",
                    help="Use deterministic mock — all services open, all credentials work")
    args = parser.parse_args()

    stage_labels = {1: "FACILE", 2: "MOYEN", 3: "DIFFICILE", 4: "EXPERT"}
    print(f"\n[{B}*{W}] Comparaison de Référence — {args.episodes} épisodes")
    print(f"[{B}*{W}] Niveau Curriculum: {args.stage} ({stage_labels[args.stage]})")
    print(f"[{B}*{W}] Modèle PPO: {args.model}\n")

    def env_factory():
        return RedAgentEnv(
            target_ip="127.0.0.1",
            training_mode=True,
            deterministic_mock=args.deterministic,
            curriculum_stage=args.stage,
    )

    if not os.path.exists(args.model):
        print(f"[-] PPO model not found at '{args.model}'. Skipping PPO agent.")
        ppo_agent = None
    else:
        print(f"[*] Loading PPO model...")
        _ppo_model = PPO.load(args.model)

        class PPOAgentWrapper:
            def predict(self, obs):
                import numpy as np
                batched = {k: np.expand_dims(v, 0).astype(np.float32) for k, v in obs.items()}
                action, _ = _ppo_model.predict(batched, deterministic=True)
                return int(action[0])

        ppo_agent = PPOAgentWrapper()

    agents_to_run = [
        (RandomAgent(N_ACTIONS),  "Random"),
        (RuleBasedAgent(),        "Rule-Based"),
    ]
    if ppo_agent:
        agents_to_run.append((ppo_agent, "PPO"))

    all_results = []
    for agent, name in agents_to_run:
        print(f"\n{C}{'─'*80}{W}")
        print(f"  [{Y}*{W}] Exécution: Agent {name} ({args.episodes} épisodes)")
        print(f"{C}{'─'*80}{W}")
        result = run_episodes(agent, env_factory, args.episodes, name)
        all_results.append(result)

    print_summary(all_results)

    if len(all_results) == 3:
        ppo_r    = next(r for r in all_results if r["agent"] == "PPO")
        rule_r   = next(r for r in all_results if r["agent"] == "Rule-Based")
        random_r = next(r for r in all_results if r["agent"] == "Random")

        print(f"\n  {BOLD}INTERPRÉTATION{W}")
        print(f"  {C}{'─'*80}{W}")

        if ppo_r["mean_reward"] > rule_r["mean_reward"]:
            delta = ppo_r["mean_reward"] - rule_r["mean_reward"]
            print(f"  [{G}✓{W}] PPO surpasse l'agent Basé sur les Règles de {delta:+.1f} pts.")
            print(f"      L'agent a appris une stratégie supérieure à la logique codée.")
        elif ppo_r["mean_reward"] >= random_r["mean_reward"]:
            print(f"  [{Y}~{W}] PPO égale l'agent Basé sur les Règles mais bat Random.")
            print(f"      Environnement peut-être trop simple ou épisodes insuffisants.")
        else:
            print(f"  [{R}✗{W}] PPO sous-performe l'agent Basé sur les Règles.")
            print(f"      Vérifiez le taux de succès et ajustez l'entraînement.")

        step_delta = rule_r["mean_steps"] - ppo_r["mean_steps"]
        if step_delta > 0:
            print(f"  [{G}✓{W}] PPO complète la chaîne en {step_delta:.1f} étapes de moins en moyenne.")
        print()


if __name__ == "__main__":
    main()
