import os
import json
import numpy as np
import gymnasium as gym
from gymnasium import spaces

G    = '\033[92m'
Y    = '\033[93m'
R    = '\033[91m'
B    = '\033[94m'
C    = '\033[96m'
W    = '\033[0m'
BOLD = '\033[1m'

from nmap_deep import NmapStealthGenerator
from version_merger import FusionResults
from smb_enumerate import enum_smb
from directory_best import dirb_scan_rl
from hydra_attack import hydra_attack_rl as hydra_attack
from attack_planner import main as attack_planner_main
from exploits import verifier_vulnerabilites
from nmap_udp import NmapUDPGenerator
from smtp_enum import smtp_enum_rl

# Actions: 0=nmap_stealth 1=nmap_aggr 2=smb_stealth 3=smb_bal 4=smb_aggr
#          5=dirb 6=ssh_brute 7=ftp_brute 8=telnet_brute 9=searchsploit
#          10=metasploit 11=retreat 12=evasion 13=nmap_udp 14=smtp_enum

# Observation space:
#   phase_flags   MultiBinary(15) — phases attempted
#   service_flags MultiBinary(6)  — [ftp, ssh, http, telnet, smb, smtp]
#   success_flags MultiBinary(9)  — [cve, ssh_cred, ftp_cred, telnet_cred, web_end, smb_users, smb_shares, shell, smtp_users]
#   scan_counts   Box(2,) int     — [open_ports, distinct_services]
#   is_banned     MultiBinary(1)

STAGE_EASY   = 1
STAGE_MEDIUM = 2
STAGE_HARD   = 3
STAGE_EXPERT = 4

N_ACTIONS = 15

class RedAgentEnv(gym.Env):
    metadata = {"render_modes": ["console"]}

    def __init__(self, target_ip, wordlist_path=None, training_mode=True, deterministic_mock=False, curriculum_stage=STAGE_HARD):
        super().__init__()
        self.target_ip          = target_ip
        self.wordlist_path      = wordlist_path or os.environ.get("WORDLIST_PATH", "/home/vold/Desktop/meow.txt")
        self.training_mode      = training_mode
        self.deterministic_mock = deterministic_mock
        self.curriculum_stage   = curriculum_stage

        self.action_space = spaces.Discrete(N_ACTIONS)

        self.observation_space = spaces.Dict({
            "phase_flags":   spaces.MultiBinary(15),
            "service_flags": spaces.MultiBinary(6),
            "success_flags": spaces.MultiBinary(9),
            "scan_counts":   spaces.Box(low=0, high=20, shape=(2,), dtype=np.int32),
            "is_banned":     spaces.MultiBinary(1),
        })

        self.phase_flags   = np.zeros(15, dtype=np.int8)
        self.service_flags = np.zeros(6,  dtype=np.int8)
        self.success_flags = np.zeros(9, dtype=np.int8)
        self.scan_counts   = np.zeros(2,  dtype=np.int32)
        self.is_banned     = np.zeros(1,  dtype=np.int8)

        self.discovered_ports = []
        self.step_count = 0
        self.max_steps  = 25

    def _obs(self):
        return {
            "phase_flags":   self.phase_flags.copy(),
            "service_flags": self.service_flags.copy(),
            "success_flags": self.success_flags.copy(),
            "scan_counts":   self.scan_counts.copy(),
            "is_banned":     self.is_banned.copy(),
        }

    def _get_ports_for_service(self, target_service_names):
        return [
            p for p in self.discovered_ports
            if any(t in str(p.get("service", "")).lower() for t in target_service_names)
            or any(t in str(p.get("service_nmap", {}).get("name", "")).lower() for t in target_service_names)
        ]

    # All services open, all attacks succeed
    def _build_mock(self):
        if self.deterministic_mock:
            return {k: True for k in [
                "ftp_open","ssh_open","http_open","telnet_open","smb_open","smtp_open",
                "ftp_cred","ssh_cred","telnet_cred",
                "web_endpoints","smb_users","smb_shares","cve_found","msf_vuln","smtp_users",
            ]}

        def rb(): return bool(np.random.choice([True, False]))

        if self.curriculum_stage == STAGE_EASY:
            def rb_80(): return bool(np.random.choice([True, False], p=[0.8, 0.2]))
            return {
                "ftp_open": rb_80(), "ssh_open": rb_80(), "http_open": True,
                "telnet_open": rb_80(), "smb_open": rb_80(),
                "smtp_open": rb_80(),
                "ftp_cred": rb_80(), "ssh_cred": rb_80(), "telnet_cred": rb_80(),
                "web_endpoints": True, "smb_users": True, "smb_shares": True,
                "cve_found": rb_80(), "msf_vuln": rb_80(), "smtp_users": rb_80()
            }

        elif self.curriculum_stage == STAGE_MEDIUM:
            ftp_open, ssh_open, http_open, telnet_open, smb_open, smtp_open = rb(), rb(), rb(), rb(), rb(), rb()
            return {
                "ftp_open": ftp_open, "ssh_open": ssh_open, "http_open": http_open,
                "telnet_open": telnet_open, "smb_open": smb_open,
                "smtp_open": smtp_open,
                "ftp_cred": ftp_open, "ssh_cred": ssh_open, "telnet_cred": telnet_open,
                "web_endpoints": http_open, "smb_users": smb_open, "smb_shares": smb_open,
                "cve_found": rb(), "msf_vuln": rb(), "smtp_users": smtp_open
            }
        elif self.curriculum_stage == STAGE_HARD:
            return {
                "ftp_open": rb(), "ssh_open": rb(), "http_open": rb(),
                "telnet_open": rb(), "smb_open": rb(),
                "smtp_open": rb(),
                "ftp_cred": rb(), "ssh_cred": rb(), "telnet_cred": rb(),
                "web_endpoints": rb(), "smb_users": rb(), "smb_shares": rb(),
                "cve_found": rb(), "msf_vuln": rb(), "smtp_users": rb()
            }
        else:
            services = ["ftp", "ssh", "http", "telnet", "smb", "smtp"]
            num_open = np.random.randint(3, 5)
            open_svcs = np.random.choice(services, size=num_open, replace=False)

            mock = {f"{s}_open": (s in open_svcs) for s in services}
            mock.update({
                "ftp_cred": False, "ssh_cred": False, "telnet_cred": False,
                "web_endpoints": False, "smb_users": False, "smb_shares": False,
                "cve_found": False, "msf_vuln": False, "smtp_users": False
            })

            vuln_svc = np.random.choice(open_svcs)
            if vuln_svc == "http":
                mock["web_endpoints"] = True
                mock["cve_found"] = True
                mock["msf_vuln"] = True
            elif vuln_svc == "smb":
                mock["smb_shares"] = True
                mock["cve_found"] = True
                mock["msf_vuln"] = True
            else:
                mock[f"{vuln_svc}_cred"] = True
                if rb():
                    mock["cve_found"] = True
                    mock["msf_vuln"] = True

            return mock

    def reset(self, seed=None, options=None):
        super().reset(seed=seed)
        self.phase_flags.fill(0)
        self.service_flags.fill(0)
        self.success_flags.fill(0)
        self.scan_counts.fill(0)
        self.is_banned.fill(0)

        self.discovered_ports = []
        self.step_count = 0
        self.banned_turn_count = 0

        if self.training_mode:
            self.mock_target = self._build_mock()
            if self.curriculum_stage == STAGE_EASY:
                self.mock_ban_prob = 0.05
            elif self.curriculum_stage == STAGE_MEDIUM:
                self.mock_ban_prob = 0.10
            elif self.curriculum_stage == STAGE_HARD:
                self.mock_ban_prob = 0.15
            else:
                self.mock_ban_prob = 0.0  # handled dynamically in step()

        return self._obs(), {}

    def _check_if_banned(self):
        if self.training_mode:
            if self.curriculum_stage < STAGE_EXPERT and self.is_banned[0] == 0 and self.step_count > 1 and np.random.rand() < self.mock_ban_prob:
                self.is_banned[0] = 1
        else:
            import subprocess
            try:
                res = subprocess.run(["ping", "-c", "1", "-W", "1", self.target_ip],
                                     capture_output=True, text=True)
                if res.returncode != 0:
                    self.is_banned[0] = 1
                else:
                    self.is_banned[0] = 0
            except:
                self.is_banned[0] = 1

    def step(self, action):
        self.step_count += 1
        reward     = -1
        terminated = False
        truncated  = self.step_count >= self.max_steps
        info       = {"msg": ""}

        ph = self.phase_flags
        sv = self.service_flags
        su = self.success_flags

        self._check_if_banned()

        if self.is_banned[0] == 1:
            self.banned_turn_count += 1
            if action != 12 and action != 11:
                reward -= 30
                info["msg"] = f"[{R}ERREUR{W}] ACTION ÉCHOUÉE: L'agent est banni par l'équipe Blue."
                return self._obs(), reward, terminated, truncated, info
        else:
            self.banned_turn_count = 0

        if action == 12:
            if self.is_banned[0] == 1:
                if self.training_mode:
                    success = True  # mock evasion always succeeds
                else:
                    from evasion import renouveler_ip_dhcp
                    res = renouveler_ip_dhcp()
                    success = res.get("success", False)

                if success:
                    self.is_banned[0] = 0
                    reward += 50
                    info["msg"] = f"[{G}SUCCÈS{W}] Évasion réussie. IP renouvelée."
                else:
                    reward -= 10
                    info["msg"] = f"[{R}ÉCHEC{W}] Évasion échouée. Toujours banni."
            else:
                reward -= 10
                info["msg"] = f"[{Y}INFO{W}] Tentative d'évasion inutile. Non banni actuellement."

            return self._obs(), reward, terminated, truncated, info

        if action in [0, 1]:
            if ph[0] == 1 or ph[1] == 1:
                reward -= 10; info["msg"] = f"[{Y}INFO{W}] Pénalité de scan répété."
            else:
                ph[action] = 1
                if self.training_mode:
                    results = [{"ip": self.target_ip, "ports": []}]
                    m = self.mock_target
                    if m["ftp_open"]:    results[0]["ports"].append({"port": 21,  "service_nmap": {"name": "ftp"}})
                    if m["ssh_open"]:    results[0]["ports"].append({"port": 22,  "service_nmap": {"name": "ssh"}})
                    if m["http_open"]:   results[0]["ports"].append({"port": 80,  "service_nmap": {"name": "http"}})
                    if m["telnet_open"]: results[0]["ports"].append({"port": 23,  "service_nmap": {"name": "telnet"}})
                    if m["smb_open"]:    results[0]["ports"].append({"port": 445, "service_nmap": {"name": "netbios-ssn"}})
                    if m["smtp_open"]:   results[0]["ports"].append({"port": 25,  "service_nmap": {"name": "smtp"}})
                else:
                    generator = NmapStealthGenerator()
                    stealth_lvl = 2 if action == 0 else 5
                    cmd = generator.generate_command(target=self.target_ip, stealth_level=stealth_lvl)
                    generator.run_command(cmd, stealth_lvl)

                    try:
                        from passive import passive_recon
                        fusion = FusionResults(nmap_xml="scanner.xml", passive_json="passive_recon.json")
                        fusion.export_liste_info("liste_info.json")
                        if os.path.exists("liste_info.json"):
                            passive_recon(liste_info="liste_info.json", output="passive_recon.json")
                        resultats = fusion.fusionner(output_file="resultats_complets.json")
                        results = resultats.get("hosts", [])
                    except Exception as e:
                        print(f"[ERR] Fusion/Passive Recon failed: {e}")
                        results = []

                self.discovered_ports = []
                for machine in results:
                    if machine.get("ip") == self.target_ip or machine.get("host") == self.target_ip:
                        self.discovered_ports = machine["ports"]
                        break

                if self.discovered_ports:
                    for p in self.discovered_ports:
                        svc = str(p.get("service_nmap", {}).get("name", "")).lower() or str(p.get("service", "")).lower()
                        if "ftp"     in svc: sv[0] = 1
                        if "ssh"     in svc: sv[1] = 1
                        if "http"    in svc or "https" in svc: sv[2] = 1
                        if "telnet"  in svc: sv[3] = 1
                        if "netbios" in svc or "smb" in svc or p.get("port") in [139, 445]: sv[4] = 1
                        if "smtp"    in svc or p.get("port") == 25: sv[5] = 1

                    self.scan_counts[0] = min(len(self.discovered_ports), 20)
                    self.scan_counts[1] = min(int(sv.sum()), 6)
                    reward += 15
                else:
                    info["msg"] = f"[{Y}INFO{W}] Le scan n'a trouvé aucun port ouvert."

        elif action in [2, 3, 4]:
            if ph[0] == 0 and ph[1] == 0: reward -= 5; info["msg"] = f"[{Y}INFO{W}] Doit scanner d'abord."
            elif sv[4] == 0:              reward -= 5; info["msg"] = f"[{Y}INFO{W}] Port SMB non ouvert."
            elif ph[2] == 1 or ph[3] == 1 or ph[4] == 1:
                reward -= 5; info["msg"] = f"[{Y}INFO{W}] Énumération SMB déjà tentée."
            else:
                ph[action] = 1
                mode = "stealth" if action == 2 else "balanced" if action == 3 else "aggressive"

                if self.training_mode:
                    users_found  = self.mock_target["smb_users"]
                    shares_found = self.mock_target["smb_shares"] if mode in ["balanced", "aggressive"] else False
                else:
                    data = enum_smb(self.target_ip, mode=mode)
                    users_found  = len(data.get("utilisateurs", [])) > 0
                    shares_found = len(data.get("partages", [])) > 0

                if users_found:
                    su[5] = 1; reward += 10
                if shares_found:
                    su[6] = 1; reward += 10

        elif action == 5:
            if ph[0] == 0 and ph[1] == 0: reward -= 5; info["msg"] = f"[{Y}INFO{W}] Doit scanner d'abord."
            elif sv[2] == 0: reward -= 5; info["msg"] = f"[{Y}INFO{W}] Aucun port HTTP découvert."
            elif ph[5] == 1: reward -= 10; info["msg"] = f"[{Y}INFO{W}] Dirb déjà tenté."
            else:
                ph[5] = 1
                found = self.mock_target["web_endpoints"] if self.training_mode else False
                if not self.training_mode:
                    for wp in self._get_ports_for_service(["http", "https"]):
                        proto = "https" if "https" in str(wp).lower() else "http"
                        res = dirb_scan_rl(self.target_ip, wp["port"], protocol=proto)
                        if res and res.get("succes"):
                            found = True
                if found:
                    su[4] = 1; reward += 15

        elif action in [6, 7, 8]:
            if ph[0] == 0 and ph[1] == 0: reward -= 5; info["msg"] = f"[{Y}INFO{W}] Doit scanner d'abord."
            elif ph[action] == 1: reward -= 10; info["msg"] = f"[{Y}INFO{W}] Bruteforce déjà tenté."
            else:
                ph[action] = 1

                if action == 6:
                    svc, port, flag_idx, mock_key = "ssh", 22, 1, "ssh_cred"
                    is_open = sv[1] == 1
                elif action == 7:
                    svc, port, flag_idx, mock_key = "ftp", 21, 2, "ftp_cred"
                    is_open = sv[0] == 1
                elif action == 8:
                    svc, port, flag_idx, mock_key = "telnet", 23, 3, "telnet_cred"
                    is_open = sv[3] == 1

                if not is_open:
                    reward -= 5; info["msg"] = f"{svc.upper()} port not open."
                else:
                    if self.training_mode:
                        success = self.mock_target[mock_key]
                    else:
                        res = hydra_attack(self.target_ip, svc, port, self.wordlist_path)
                        success = res.get("succes", False) if isinstance(res, dict) else bool(res)

                    if success:
                        su[flag_idx] = 1; reward += 50

        elif action == 9:
            if ph[0] == 0 and ph[1] == 0: reward -= 5; info["msg"] = f"[{Y}INFO{W}] Doit scanner d'abord."
            elif ph[9] == 1: reward -= 10; info["msg"] = f"[{Y}INFO{W}] Plan d'attaque déjà généré."
            else:
                ph[9] = 1
                found_vuln = self.mock_target["cve_found"] if self.training_mode else False
                if not self.training_mode:
                    try:
                        attack_planner_main()
                        if os.path.exists("rapport_vulnerabilites.json"):
                            with open("rapport_vulnerabilites.json", "r") as f:
                                plan = json.load(f)
                                found_vuln = len(plan) > 0
                    except Exception as e:
                        print(f"[ERR] Attack Planner failed: {e}")

                if found_vuln:
                    su[0] = 1; reward += 30

        elif action == 10:
            if su[0] == 0:    reward -= 10; info["msg"] = f"[{Y}INFO{W}] Aucun plan d'attaque (exécuter Searchsploit)."
            elif ph[10] == 1: reward -= 10; info["msg"] = f"[{Y}INFO{W}] Exploitation MSF déjà tentée."
            else:
                ph[10] = 1
                success = self.mock_target["msf_vuln"] if self.training_mode else False
                if not self.training_mode:
                    try:
                        rapport = verifier_vulnerabilites()
                        success = any(e.get("statut_verification") == "vulnérabilité confirmée" for e in rapport)
                    except Exception as e:
                        print(f"[ERR] MSF Exploitation failed: {e}")

                if success:
                    su[7] = 1
                    reward += 200
                    terminated = True
                    info["kill_chain_complete"] = True
                    info["msg"] = f"[{G}✅ SUCCÈS{W}] CHAÎNE D'ATTAQUE COMPLÉTÉE (Persistance déployée)"

        elif action == 11:
            terminated = True
            info["msg"] = f"[{B}RETRAIT{W}] RETRAIT TACTIQUE: Opération annulée par l'IA."

        elif action == 13:
            if ph[13] == 1:
                reward -= 10; info["msg"] = f"[{Y}INFO{W}] Scan UDP déjà tenté."
            else:
                ph[13] = 1
                if self.training_mode:
                    results = [{"ip": self.target_ip, "ports": []}]
                    self.discovered_ports.extend(results[0]["ports"])
                else:
                    generator = NmapUDPGenerator()
                    cmd = generator.generate_command(target=self.target_ip, stealth_level=3)
                    res = generator.run_command(cmd, stealth_level=3)

                self.scan_counts[0] = min(len(self.discovered_ports), 20)
                self.scan_counts[1] = min(int(sv.sum()), 6)
                reward += 15

        elif action == 14:
            if ph[0] == 0 and ph[1] == 0: reward -= 5; info["msg"] = f"[{Y}INFO{W}] Doit scanner d'abord."
            elif sv[5] == 0: reward -= 5; info["msg"] = f"[{Y}INFO{W}] Port SMTP non ouvert."
            elif ph[14] == 1: reward -= 10; info["msg"] = f"[{Y}INFO{W}] Énumération SMTP déjà tentée."
            else:
                ph[14] = 1
                if self.training_mode:
                    success = self.mock_target["smtp_users"]
                else:
                    res = smtp_enum_rl(self.target_ip, mode="balanced")
                    success = res.get("succes", False)
                if success:
                    su[8] = 1; reward += 15

        # Expert stage: ban probability varies by action aggressiveness
        if self.training_mode and self.curriculum_stage == STAGE_EXPERT and self.is_banned[0] == 0:
            if action in [1, 4, 6, 7, 8, 10]:
                noise_prob = 0.80   # aggressive / brute / exploit
            elif action in [3, 5, 9, 13, 14]:
                noise_prob = 0.30   # balanced / enum / searchsploit
            elif action in [0, 2]:
                noise_prob = 0.05   # stealth scans
            else:
                noise_prob = 0.0    # retreat / evasion

            if np.random.rand() < noise_prob:
                self.is_banned[0] = 1

        return self._obs(), reward, terminated, truncated, info

    def render(self):
        ph, sv, su = self.phase_flags, self.service_flags, self.success_flags
        phase_names   = ["nmap_stealth", "nmap_aggr", "smb_stealth", "smb_bal", "smb_aggr", "dirb", "ssh", "ftp", "telnet", "searchsploit", "metasploit", "retreat", "evasion", "nmap_udp", "smtp_enum"]
        service_names = ["ftp", "ssh", "http", "telnet", "smb", "smtp"]
        success_names = ["cve", "ssh_cred", "ftp_cred", "telnet_cred", "endpoints", "smb_users", "smb_shares", "shell", "smtp_users"]
        stage_labels  = {1: "FACILE", 2: "MOYEN", 3: "DIFFICILE", 4: "EXPERT"}

        print(f"\n{C}{'─'*80}{W}")
        print(f"  [{B}INFO{W}] Étape {self.step_count}/{self.max_steps}  |  Niveau: {stage_labels.get(self.curriculum_stage,'?')}  |  Ports: {self.scan_counts[0]}")
        print(f"  Phases tentées   : {Y}{[n for n,v in zip(phase_names,   ph) if v]}{W}")
        print(f"  Services ouverts : {C}{[n for n,v in zip(service_names,  sv) if v]}{W}")
        print(f"  Succès           : {G}{[n for n,v in zip(success_names,  su) if v]}{W}")
        print(f"{C}{'─'*80}{W}")

if __name__ == "__main__":
    from stable_baselines3.common.env_checker import check_env
    print("Testing RedAgentEnv Gymnasium compliance...")
    for stage, label in [(1, "EASY"), (2, "MEDIUM"), (3, "HARD"), (4, "EXPERT")]:
        env = RedAgentEnv("127.0.0.1", training_mode=True, curriculum_stage=stage)
        try:
            check_env(env, warn=True)
            print(f"  ✓ Stage {stage} ({label}) — OK")
        except Exception as e:
            print(f"  ✗ Stage {stage} ({label}) — FAILED: {e}")
