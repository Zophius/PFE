#!/usr/bin/env python3

import json
import xml.etree.ElementTree as ET
import os
import sys
from typing import Dict, List, Any

class FusionResults:

    def __init__(self, nmap_xml: str = "scanner.xml", passive_json: str = "passive_recon.json"):
        self.nmap_xml     = nmap_xml
        self.passive_json = passive_json

    def fusionner(self, output_file: str = "resultats_complets.json") -> Dict:
        print("\n" + "="*70)
        print("  FUSION DES RÉSULTATS NMAP + PASSIVE_RECON")
        print("="*70)

        versions      = self._load_passive_results()
        nmap_results  = self._parse_nmap_xml()
        resultats     = self._merge_data(nmap_results, versions)

        with open(output_file, "w") as f:
            json.dump(resultats, f, indent=2)

        print(f"\n[✓] Résultats fusionnés → {output_file}")
        self._afficher_resume(resultats)

        return resultats

    def _load_passive_results(self) -> Dict:
        if not os.path.exists(self.passive_json):
            print(f"[!] {self.passive_json} introuvable")
            return {}

        with open(self.passive_json, "r") as f:
            data = json.load(f)

        print(f"[+] Chargé : {self.passive_json}")
        return data

    def _parse_nmap_xml(self) -> Dict:
        if not os.path.exists(self.nmap_xml):
            print(f"[!] {self.nmap_xml} introuvable")
            return {}

        results = {
            "nmap_version": None,
            "scan_info": {},
            "hosts": []
        }

        try:
            tree = ET.parse(self.nmap_xml)
            root = tree.getroot()

            results["nmap_version"] = root.get("version", "unknown")

            scan_info = root.find("scaninfo")
            if scan_info is not None:
                results["scan_info"] = {
                    "type":     scan_info.get("type",     "unknown"),
                    "protocol": scan_info.get("protocol", "unknown"),
                    "services": scan_info.get("services", "unknown")
                }

            for host in root.findall("host"):
                host_data = {"ip": None, "mac": None, "status": None, "ports": []}

                addr = host.find("address")
                if addr is not None and addr.get("addrtype") == "ipv4":
                    host_data["ip"] = addr.get("addr")

                if addr is not None and addr.get("addrtype") == "mac":
                    host_data["mac"]    = addr.get("addr")
                    host_data["vendor"] = addr.get("vendor", "unknown")

                status = host.find("status")
                if status is not None:
                    host_data["status"] = status.get("state",  "unknown")
                    host_data["reason"] = status.get("reason", "unknown")

                for port in host.findall("ports/port"):
                    port_data = {
                        "port":     int(port.get("portid")),
                        "protocol": port.get("protocol", "tcp"),
                        "state":    None,
                        "service":  {"name": None, "product": None, "version": None}
                    }

                    state = port.find("state")
                    if state is not None:
                        port_data["state"] = state.get("state", "unknown")

                    service = port.find("service")
                    if service is not None:
                        port_data["service"]["name"]    = service.get("name",    "unknown")
                        port_data["service"]["product"] = service.get("product", None)
                        port_data["service"]["version"] = service.get("version", None)

                    host_data["ports"].append(port_data)

                results["hosts"].append(host_data)

            print(f"[+] Chargé : {self.nmap_xml}")
            print(f"    - {len(results['hosts'])} hôte(s) trouvé(s)")

            return results

        except Exception as e:
            print(f"[ERREUR] Parsing XML : {e}")
            return {}

    def _merge_data(self, nmap_results: Dict, passive_results: Dict) -> Dict:
        resultats = {
            "source_nmap": nmap_results.get("nmap_version", "unknown"),
            "scan_info":   nmap_results.get("scan_info", {}),
            "hosts":       []
        }

        if not nmap_results.get("hosts"):
            for ip, ports in passive_results.items():
                host_data = {"ip": ip, "mac": None, "status": "unknown", "ports": []}
                for port, info in ports.items():
                    host_data["ports"].append({
                        "port":     int(port),
                        "protocol": "tcp",
                        "state":    "open",
                        "service":  {
                            "name":    info.get("service", "unknown"),
                            "product": None,
                            "version": None
                        },
                        "version_detectee": {
                            "value":         info.get("version"),
                            "detectabilite": info.get("detectabilite", 0.0)
                        }
                    })
                resultats["hosts"].append(host_data)
            return resultats

        for host_nmap in nmap_results["hosts"]:
            ip        = host_nmap["ip"]
            host_data = {
                "ip":     ip,
                "mac":    host_nmap.get("mac"),
                "vendor": host_nmap.get("vendor"),
                "status": host_nmap.get("status"),
                "ports":  []
            }

            versions_host = {}
            if passive_results and ip in passive_results:
                versions_host = passive_results[ip]

            for port_nmap in host_nmap["ports"]:
                port_num  = str(port_nmap["port"])
                port_data = {
                    "port":             port_nmap["port"],
                    "protocol":         port_nmap["protocol"],
                    "state":            port_nmap["state"],
                    "service_nmap":     port_nmap["service"],
                    "version_detectee": None,
                    "detectabilite":    0.0
                }

                if port_num in versions_host:
                    port_data["version_detectee"] = versions_host[port_num].get("version")
                    port_data["detectabilite"]    = versions_host[port_num].get("detectabilite", 0.0)
                    port_data["service_passive"]  = versions_host[port_num].get("service")

                host_data["ports"].append(port_data)

            resultats["hosts"].append(host_data)

        return resultats

    def export_liste_info(self, output_file: str = "liste_info.json"):
        nmap_results = self._parse_nmap_xml()
        liste_hotes  = []
        for host in nmap_results.get("hosts", []):
            donnees_hote = {"host": host["ip"], "ports": []}
            for port in host["ports"]:
                if port["state"] == "open":
                    donnees_hote["ports"].append({
                        "port":    port["port"],
                        "service": port["service"]["name"] or "unknown",
                        "product": port["service"]["product"] or "",
                        "version": port["service"]["version"] or ""
                    })
            if donnees_hote["ports"]:
                liste_hotes.append(donnees_hote)

        with open(output_file, "w", encoding="utf-8") as f:
            json.dump(liste_hotes, f, indent=4, ensure_ascii=False)
        print(f"[OK] Résultats extraits pour passive recon → {output_file}")

    def _afficher_resume(self, resultats: Dict):
        print("\n" + "-"*70)
        print("  RÉSUMÉ DES RÉSULTATS")
        print("-"*70)

        for host in resultats["hosts"]:
            print(f"\n  Hôte : {host['ip']} ({host.get('status', 'unknown')})")
            if host.get('mac'):
                print(f"  MAC  : {host['mac']} ({host.get('vendor', 'unknown')})")

            ports_ouverts = [p for p in host["ports"] if p["state"] == "open"]
            print(f"  Ports ouverts : {len(ports_ouverts)}")

            for port in ports_ouverts:
                service         = port["service_nmap"]["name"] or port.get("service_passive", "unknown")
                version_nmap    = port["service_nmap"].get("version") or port["service_nmap"].get("product")
                version_detectee = port["version_detectee"]

                if version_detectee:
                    print(f"    - {port['port']}/{port['protocol']} : {service} → {version_detectee[:50]} (détectabilité: {port['detectabilite']})")
                elif version_nmap:
                    print(f"    - {port['port']}/{port['protocol']} : {service} → {version_nmap[:50]} (via Nmap -sV)")
                else:
                    print(f"    - {port['port']}/{port['protocol']} : {service} (version non détectée)")


if __name__ == "__main__":
    NMAP_XML     = "scanner.xml"
    PASSIVE_JSON = "passive_recon.json"
    OUTPUT       = "resultats_complets.json"

    if not os.path.exists(NMAP_XML):
        print(f"[ERREUR] Fichier {NMAP_XML} introuvable")
        print("[INFO] Lancez d'abord nmap_deep.py pour générer scanner.xml")
        sys.exit(1)

    if not os.path.exists(PASSIVE_JSON):
        print(f"[INFO] {PASSIVE_JSON} introuvable. Génération de liste_info.json pour la phase passive...")
        fusion = FusionResults(nmap_xml=NMAP_XML)
        fusion.export_liste_info("liste_info.json")
        sys.exit(0)

    fusion    = FusionResults(nmap_xml=NMAP_XML, passive_json=PASSIVE_JSON)
    resultats = fusion.fusionner(output_file=OUTPUT)

    print(f"\n[✓] Terminé ! Fichier complet : {OUTPUT}")
