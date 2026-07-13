#!/usr/bin/env python3

import subprocess
import time
import os
import sys
from typing import Dict


class NmapUDPGenerator:
    def __init__(self):
        self.levels = {
            1: "MAXIMUM_STEALTH",
            2: "HIGH_STEALTH",
            3: "MEDIUM_STEALTH",
            4: "LOW_STEALTH",
            5: "AGGRESSIVE"
        }

        self._configs = {
            1: {"timing": "-T1", "top_ports": 20,   "scan_delay": "10s", "max_rate": None, "detectabilite": 0.15},
            2: {"timing": "-T1", "top_ports": 50,   "scan_delay": "5s",  "max_rate": None, "detectabilite": 0.30},
            3: {"timing": "-T2", "top_ports": 100,  "scan_delay": None,  "max_rate": 1,    "detectabilite": 0.50},
            4: {"timing": "-T3", "top_ports": 500,  "scan_delay": None,  "max_rate": 5,    "detectabilite": 0.80},
            5: {"timing": "-T4", "top_ports": 1000, "scan_delay": None,  "max_rate": 20,   "detectabilite": 0.95}
        }

    def generate_command(self, target: str, stealth_level: int = 3) -> str:
        if stealth_level not in self.levels:
            stealth_level = 3

        cfg = self._configs[stealth_level]

        cmd_parts = ["nmap", "-sU", "-Pn", "-n"]
        cmd_parts.append(f"--top-ports {cfg['top_ports']}")
        cmd_parts.append(cfg["timing"])

        if cfg["max_rate"]:
            cmd_parts.append(f"--max-rate {cfg['max_rate']}")
        if cfg["scan_delay"]:
            cmd_parts.append(f"--scan-delay {cfg['scan_delay']}")

        if stealth_level <= 3:
            cmd_parts.extend([
                "--randomize-hosts",
                "--max-retries 2",
                "--defeat-icmp-ratelimit"
            ])

        cmd_parts.extend(["-oX", "scanner_udp.xml"])
        cmd_parts.append(target)

        return " ".join(cmd_parts)

    def run_command(self, command: str, stealth_level: int = 3) -> Dict:
        cfg           = self._configs.get(stealth_level, self._configs[3])
        detectabilite = cfg["detectabilite"]

        print("\n" + "=" * 70)
        print(f"  NMAP UDP — Niveau {stealth_level} ({self.levels[stealth_level]})")
        print(f"  Détectabilité Blue Bot : {detectabilite}")
        print("=" * 70)
        print(f"  Commande : {command}")
        print("-" * 70)

        debut = time.time()

        try:
            result = subprocess.run(
                command,
                shell=True,
                capture_output=True,
                text=True
            )

            duree  = round(time.time() - debut, 1)
            succes = (result.returncode == 0)

            if result.stderr.strip():
                print("\n[NMAP UDP WARNINGS]")
                print(result.stderr[:300])

            ports_ouverts = [
                ligne for ligne in result.stdout.splitlines()
                if "/udp" in ligne and "open" in ligne
            ]

            print(f"  [OK] Scan terminé en    : {duree}s")
            print(f"  [OK] Code retour        : {result.returncode}")
            print(f"  [OK] XML sauvegardé     : scanner_udp.xml")
            print(f"  [OK] Ports ouverts      : {len(ports_ouverts)}")
            print("=" * 70)

            return {
                "succes": succes,
                "duree_secondes": duree,
                "stealth_level": stealth_level,
                "detectabilite": detectabilite,
                "ports_ouverts": len(ports_ouverts),
                "sortie_xml": "scanner_udp.xml" if os.path.exists("scanner_udp.xml") else None,
                "code_retour": result.returncode
            }

        except Exception as e:
            return {
                "succes": False,
                "duree_secondes": round(time.time() - debut, 1),
                "stealth_level": stealth_level,
                "detectabilite": detectabilite,
                "sortie_xml": None,
                "erreur": str(e)
            }

    def get_action_space(self) -> Dict:
        return {"stealth_level": [1, 2, 3, 4, 5]}


if __name__ == "__main__":
    if os.geteuid() != 0:
        print("[-] Ce script nécessite sudo (scan UDP raw socket)")
        sys.exit(1)

    MA_CIBLE  = "192.168.56.107"
    generator = NmapUDPGenerator()

    action = {"stealth_level": 3}
    print(f"\n[RL] Action choisie manuellement : {action}")

    cmd       = generator.generate_command(target=MA_CIBLE, stealth_level=action["stealth_level"])
    metriques = generator.run_command(cmd, action["stealth_level"])

    print(f"\n[RL] Métriques retournées à l'environnement :")
    for k, v in metriques.items():
        print(f"     {k:<20} : {v}")
