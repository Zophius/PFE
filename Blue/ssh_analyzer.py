import re
import time

class SSHAnalyzer:
    def __init__(self):
        self.FAIL_WINDOW = 90
        self.SUCCESS_WINDOW = 150
        self.FAIL_THRESHOLD = 5
        self.ip_log = {}

        self.pattern = re.compile(
            r"sshd(?:-session)?\[(?P<pid>\d+)\]:\s+"
            r"(?P<status>Failed|Accepted)\s+(?:password|none|publickey|keyboard-interactive)\s+for\s+"
            r"(?:invalid user\s+)?(?P<user>\S+)\s+from\s+"
            r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+"
            r"port\s+(?P<port>\d+)"
        )

    def analyze(self, line):
        result = {'type': 'ssh', 'raw': line, 'alerts': [], 'events': []}
        
        m = self.pattern.search(line)
        if not m:
            return None
            
        ip = m.group("ip")
        status = m.group("status")
        pid = int(m.group("pid"))

        event_ts = int(time.time())
        
        if ip not in self.ip_log:
            self.ip_log[ip] = {
                "fail_events": [],
                "last_fail_ts": None,
                "last_success_ts": None,
            }
        entry = self.ip_log[ip]

        if status == "Failed":            
            entry["fail_events"].append(event_ts)
            entry["last_fail_ts"] = event_ts
            entry["fail_events"] = [
                t for t in entry["fail_events"] 
                if event_ts - t <= self.FAIL_WINDOW
            ]

            result['events'].append({
                "type": "ssh_auth_fail",
                "ip": ip,
                "timestamp": event_ts,
                "details": {
                    "fail_count_window": len(entry["fail_events"]),
                    "user": m.group("user"),
                    "port": m.group("port")
                }
            })
            
            result['alerts'].append({
                'level': 'high' if len(entry["fail_events"]) >= self.FAIL_THRESHOLD else 'medium',
                'msg': f'SSH Auth Failure from {ip} for user {m.group("user")}'
            })

        elif status == "Accepted":
            entry["last_success_ts"] = event_ts
            
            result['events'].append({
                "type": "ssh_auth_success",
                "ip": ip,
                "timestamp": event_ts,
                "details": {}
            })

            if len(entry["fail_events"]) >= self.FAIL_THRESHOLD:
                window = event_ts - entry["fail_events"][0]
                if window <= self.SUCCESS_WINDOW:    
                    result['events'].append({
                        "type": "ssh_bruteforce_success",
                        "ip": ip,
                        "timestamp": event_ts,
                        "details": {
                            "fail_count": len(entry["fail_events"]),
                            "window_seconds": window
                        }
                    })
                    result['alerts'].append({
                        'level': 'critical',
                        'msg': f'SSH BRUTEFORCE SUCCESS from {ip} for user {m.group("user")}'
                    })
                
            entry["fail_events"].clear()

        return result if result['events'] else None
