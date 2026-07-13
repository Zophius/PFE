import time
from database import log_alert
from config import WHITELIST_IPS

class CorrelationEngine:
    def __init__(self):
        self.state = {}
        self.failure_events = ["ftp_auth_fail", "ssh_auth_fail"]
        self.last_processed_id = 0

        self.trusted_ips = WHITELIST_IPS

    def is_whitelisted(self, ip_str):
        return ip_str in self.trusted_ips

    def decay_scores(self):
        current_time = time.time()
        expired_ips = []
        alerts_to_emit = []

        for ip, data in self.state.items():
            time_since_last = current_time - data["last_event"]

            # Decay every 30 seconds
            if time_since_last > 30:
                decay_intervals = int(time_since_last // 30)
                if decay_intervals > 0:
                    data["score"] = max(0, data["score"] - (decay_intervals * 2))
                    data["last_event"] += decay_intervals * 30

                    old_state = data["state"]
                    if data["score"] < 8 and data["state"] != "normal":
                        data["state"] = "normal"
                        if old_state != "normal":
                            alerts_to_emit.append({
                                'ip': ip,
                                'state': 'normal',
                                'score': data['score'],
                                'msg': f"✓ {ip} downgraded to NORMAL (score: {data['score']})"
                            })
                    elif 8 <= data["score"] < 12 and data["state"] == "intruder":
                        data["state"] = "suspicious"
                        alerts_to_emit.append({
                            'ip': ip,
                            'state': 'suspicious',
                            'score': data['score'],
                            'msg': f"⚠ {ip} downgraded to SUSPICIOUS (score: {data['score']})"
                        })

            if data["score"] == 0 and time_since_last > 600:
                expired_ips.append(ip)

        for ip in expired_ips:
            del self.state[ip]

        return alerts_to_emit

    def process_events(self, events):
        alerts_to_emit = []

        for event in events:
            self.last_processed_id = max(self.last_processed_id, event.get("id", 0))
            ip = event.get("ip") or "unknown"

            if ip == "unknown":
                continue

            if self.is_whitelisted(ip):
                continue

            if ip not in self.state:
                self.state[ip] = {
                    "score": 0,
                    "last_event": event["timestamp"],
                    "state": "normal",
                    "attempts": 0,
                    "event_counts": {}
                }

            if event["timestamp"] > self.state[ip]["last_event"]:
                self.state[ip]["last_event"] = event["timestamp"]

            event_type = event["type"]

            if event_type not in self.state[ip]["event_counts"]:
                self.state[ip]["event_counts"][event_type] = 0
            self.state[ip]["event_counts"][event_type] += 1

            prev_score = self.state[ip]["score"]
            prev_state = self.state[ip]["state"]

            if event_type in self.failure_events:
                self.state[ip]["score"] += 1
                self.state[ip]["attempts"] += 1

            elif event_type in ["ftp_bruteforce_success", "ssh_bruteforce_success"]:
                self.state[ip]["score"] += 20
                alerts_to_emit.append({
                    'ip': ip,
                    'state': 'intruder',
                    'score': self.state[ip]["score"],
                    'msg': f"🚨 BRUTEFORCE SUCCESS from {ip}!",
                    'level': 'critical'
                })

            elif event_type == "web_enum_detected":
                self.state[ip]["score"] += 3

            elif event_type == "web_exploit_attempt":
                self.state[ip]["score"] += 8

            elif event_type == "port_scan":
                if self.state[ip]["event_counts"]["port_scan"] <= 3:
                    self.state[ip]["score"] += 1

            curr_score = self.state[ip]["score"]

            new_alerts = self._check_state_transition(ip, prev_score, prev_state, curr_score, event_type)
            alerts_to_emit.extend(new_alerts)

        return alerts_to_emit

    def _check_state_transition(self, ip, prev_score, prev_state, curr_score, event_type):
        alerts = []

        if curr_score >= 15 and prev_state != "intruder":
            self.state[ip]["state"] = "intruder"
            msg = f"🚨 HIGH ALERT! INTRUSION DETECTED from {ip} (Score: {curr_score})"
            log_alert(ip, self.state[ip]["state"], curr_score, event_type)
            alerts.append({
                'ip': ip,
                'state': 'intruder',
                'score': curr_score,
                'msg': msg,
                'level': 'critical'
            })

        elif curr_score >= 8 and prev_state == "normal":
            self.state[ip]["state"] = "suspicious"
            msg = f"⚠ WARNING: Suspicious activity from {ip} (Score: {curr_score})"
            log_alert(ip, self.state[ip]["state"], curr_score, event_type)
            alerts.append({
                'ip': ip,
                'state': 'suspicious',
                'score': curr_score,
                'msg': msg,
                'level': 'high'
            })

        return alerts
