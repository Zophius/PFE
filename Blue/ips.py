#!/usr/bin/env python3

import subprocess
import threading
import time

METASPLOITABLE_HOST = "msfadmin@192.168.56.107"
METASPLOITABLE_PASS = "msfadmin"

SSH_OPTS = (
    "-o StrictHostKeyChecking=no "
    "-o HostKeyAlgorithms=+ssh-rsa "
    "-o PubkeyAcceptedAlgorithms=+ssh-rsa "
    "-o KexAlgorithms=+diffie-hellman-group1-sha1"
)

BAN_DURATION  = 120
ML_WINDOW     = 60
ML_THRESHOLD  = 3    


class IPSEngine:
    def __init__(self, correlator, notify_fn):
        self.correlator = correlator
        self.notify     = notify_fn

        self._ml_hits = {}
        self._banned = {}
        self._blocked_ports = {}
        self._lock = threading.Lock()

    def report_ml_anomaly(self, ip, score):
        if not ip or ip == 'unknown':
            return

        now = time.time()

        with self._lock:
            if ip in self._banned and now < self._banned[ip]:
                return

            hits = self._ml_hits.setdefault(ip, [])
            hits.append(now)
            self._ml_hits[ip] = [t for t in hits if now - t <= ML_WINDOW]
            hit_count = len(self._ml_hits[ip])

        corr_state = self._corr_state(ip)

        print(
            f"[IPS] ML anomaly | ip={ip} score={score:.4f} "
            f"hits={hit_count}/{ML_THRESHOLD} corr_state={corr_state}"
        )

        if hit_count >= 5 or (hit_count >= ML_THRESHOLD and corr_state in ('suspicious', 'intruder')):
            trigger_src = 'ML-ANOMALY' if corr_state == 'normal' else 'ML+CORR'
            self._trigger(ip, source=trigger_src)

    def report_intruder(self, ip):
        if not ip or ip == 'unknown':
            return

        print(f"[IPS] Rule-based intruder detected for {ip} – triggering auto-ban")
        self._trigger(ip, source='RULE-BASED')


    def _corr_state(self, ip):
        try:
            return self.correlator.state.get(ip, {}).get('state', 'normal')
        except Exception:
            return 'normal'

    def _infer_port(self, ip):
        try:
            counts = self.correlator.state.get(ip, {}).get('event_counts', {})
            ssh_fails = counts.get('ssh_auth_fail', 0)
            ftp_fails = counts.get('ftp_auth_fail', 0)
            web_hits  = counts.get('web_exploit_attempt', 0) + counts.get('web_enum_detected', 0)

            if ftp_fails > 0 and ftp_fails >= web_hits:
                return 21
            if web_hits > 0:
                return 80
        except Exception:
            pass
        return None   

    def _trigger(self, ip, source):
        if source == 'RULE-BASED':
            port = None
        else:
            port = self._infer_port(ip)

        with self._lock:
            now = time.time()
            if port is not None:
                if port in self._blocked_ports and now < self._blocked_ports[port]:
                    return
                self._blocked_ports[port] = now + BAN_DURATION
            else:
                if ip in self._banned and now < self._banned[ip]:
                    return
                self._banned[ip] = now + BAN_DURATION

            self._ml_hits.pop(ip, None)

        if port is not None:
            self._block_port(ip, port, source)
        else:
            self._ban_ip(ip, source)

    def _ban_ip(self, ip, source):
        msg = f"[IPS/{source}] Temporarily banning {ip} for {BAN_DURATION}s"
        print(msg)
        self.notify(msg, 'critical')

        ok = self._ssh(
            f'echo {METASPLOITABLE_PASS} | sudo -S iptables -A INPUT -s {ip} -j DROP'
        )
        if ok:
            self.notify(
                f"[IPS] iptables DROP added for {ip} — auto-unban in {BAN_DURATION}s",
                'ips-action'
            )
            threading.Timer(BAN_DURATION, self._unban_ip, args=(ip,)).start()
        else:
            self.notify(f"[IPS] Failed to ban {ip} via iptables", 'warning')
            with self._lock:
                self._banned.pop(ip, None)

    def _unban_ip(self, ip):
        print(f"[IPS] Auto-unbanning {ip}")
        ok = self._ssh(
            f'echo {METASPLOITABLE_PASS} | sudo -S iptables -D INPUT -s {ip} -j DROP'
        )
        with self._lock:
            self._banned.pop(ip, None)
        level = 'ips-lift' if ok else 'warning'
        msg = (
            f"[IPS] Auto-unban complete — {ip} removed after {BAN_DURATION}s"
            if ok else
            f"[IPS] Auto-unban for {ip} may have failed — verify iptables manually"
        )
        print(msg)
        self.notify(msg, level)

    def _block_port(self, ip, port, source):
        svc = {21: 'FTP', 80: 'HTTP'}.get(port, f'port {port}')
        msg = f"[IPS/{source}] Blocking {svc} (port {port}) — attacker: {ip}"
        print(msg)
        self.notify(msg, 'critical')

        ok = self._ssh(
            f'echo {METASPLOITABLE_PASS} | sudo -S iptables -A INPUT -p tcp --dport {port} -j DROP'
        )

        if ok:
            self.notify(
                f"[IPS] {svc} blocked on Metasploitable2 — auto-restore in {BAN_DURATION}s",
                'ips-action'
            )
            threading.Timer(BAN_DURATION, self._reopen_port, args=(ip, port)).start()
        else:
            self.notify(f"[IPS] Failed to block {svc} — check SSH connectivity", 'warning')
            with self._lock:
                self._blocked_ports[port] = time.time() + 60

    def _reopen_port(self, ip, port):
        svc = {21: 'FTP', 80: 'HTTP'}.get(port, f'port {port}')
        print(f"[IPS] Auto-restoring {svc} (port {port})")

        ok = self._ssh(
            f'echo {METASPLOITABLE_PASS} | sudo -S iptables -D INPUT -p tcp --dport {port} -j DROP'
        )

        with self._lock:
            self._blocked_ports.pop(port, None)

        level = 'ips-lift' if ok else 'warning'
        msg = (
            f"[IPS] Auto-restore complete — {svc} back online after {BAN_DURATION}s"
            if ok else
            f"[IPS] Auto-restore for {svc} may have failed — verify manually"
        )
        print(msg)
        self.notify(msg, level)

    def _ssh(self, remote_cmd):
        """Execute a command on Metasploitable2 via sshpass. Returns True on success."""

        full_cmd = (
            f'sshpass -p {METASPLOITABLE_PASS} '
            f'ssh {SSH_OPTS} {METASPLOITABLE_HOST} "{remote_cmd}"'
        )
        try:
            subprocess.run(
                full_cmd, shell=True, check=True,
                timeout=10, capture_output=True, text=True
            )
            return True
        except subprocess.CalledProcessError as e:
            print(f"[IPS] SSH command failed (exit {e.returncode}): {e.stderr.strip()}")
            return False
        except Exception as e:
            print(f"[IPS] SSH error: {e}")
            return False

    
    def get_ml_hit_count(self, ip):
        """Return the number of ML anomaly hits within the current sliding window for the given IP."""
        with self._lock:
            return len(self._ml_hits.get(ip, []))

    def status(self):
        with self._lock:
            now = time.time()
            return {
                'banned_ips':     [ip for ip, exp in self._banned.items() if now < exp],
                'blocked_ports':  [p  for p,  exp in self._blocked_ports.items() if now < exp],
                'ml_tracked_ips': len(self._ml_hits),
            }
