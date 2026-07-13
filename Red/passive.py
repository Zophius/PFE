#!/usr/bin/env python3

import socket
import subprocess
import json
import re
import os

TIMEOUT = 3

DETECTORS = {
    21:   lambda ip, p: _banner(ip, p),
    22:   lambda ip, p: _banner(ip, p),
    25:   lambda ip, p: _banner(ip, p),
    80:   lambda ip, p: _http_server(ip, p),
    443:  lambda ip, p: _http_server(ip, p),
    445:  lambda ip, p: _smb_version(ip),
    3306: lambda ip, p: _mysql_version(ip, p),
    5432: lambda ip, p: _pgsql_ssl(ip, p),
    8080: lambda ip, p: _http_server(ip, p),
    8180: lambda ip, p: _http_server(ip, p),
}


def _banner(ip, port):
    try:
        s = socket.socket()
        s.settimeout(TIMEOUT)
        s.connect((ip, port))
        banner = s.recv(256).decode(errors='ignore').strip().split('\n')[0]
        s.close()
        return banner if banner else None
    except:
        return None


def _http_server(ip, port):
    try:
        s = socket.socket()
        s.settimeout(TIMEOUT)
        s.connect((ip, port))
        s.send(f"HEAD / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode())
        resp = s.recv(1024).decode(errors='ignore')
        s.close()
        match = re.search(r"Server:\s*([^\r\n]+)", resp, re.I)
        return match.group(1).strip() if match else None
    except:
        return None


def _smb_version(ip):
    try:
        r = subprocess.run(["smbclient", "-L", ip, "-N"],
                           capture_output=True, text=True, timeout=8)
        match = re.search(r"Samba\s+([\d\.]+[^\s]*)", r.stdout + r.stderr)
        return f"Samba {match.group(1)}" if match else None
    except:
        return None


def _mysql_version(ip, port):
    try:
        s = socket.socket()
        s.settimeout(TIMEOUT)
        s.connect((ip, port))
        banner = s.recv(128).decode(errors='ignore')
        s.close()
        match = re.search(r"(\d+\.\d+\.\d+)", banner)
        return f"MySQL {match.group(1)}" if match else banner.split('\x00')[0]
    except:
        return None


def _pgsql_ssl(ip, port):
    try:
        s = socket.socket()
        s.settimeout(TIMEOUT)
        s.connect((ip, port))
        s.send(b'\x00\x00\x00\x08\x04\xd2\x16\x2f')
        resp = s.recv(1)
        s.close()
        return "PostgreSQL (SSL accepted)" if resp == b'S' else None
    except:
        return None


def passive_recon(liste_info="liste_info.json", output="passive_recon.json"):
    if not os.path.exists(liste_info):
        print(f"[!] {liste_info} introuvable")
        return

    with open(liste_info) as f:
        hosts = json.load(f)

    results = {}

    for host in hosts:
        ip = host['host']
        results[ip] = {}

        for p in host['ports']:
            port    = p['port']
            service = p.get('service', 'unknown')

            version = None
            detect  = 0.0

            if port in DETECTORS:
                version = DETECTORS[port](ip, port)
                detect  = 0.05 if port != 445 else 0.15
            else:
                version = _banner(ip, port)
                detect  = 0.05 if version else 0.0

            results[ip][str(port)] = {
                "service": service,
                "version": version,
                "detectabilite": detect
            }

            status  = "✓" if version else "~"
            v_short = version[:50] if version else "non détecté"
            print(f"  [{status}] {port}/{service}: {v_short}")

    with open(output, "w") as f:
        json.dump(results, f, indent=2)

    print(f"\n[✓] Sauvegardé → {output}")
    return results


if __name__ == "__main__":
    passive_recon()
