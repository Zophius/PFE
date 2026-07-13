import re
import time
from datetime import datetime

class FTPAnalyzer:
    def __init__(self):
        self.FAIL_WINDOW = 90
        self.SUCCESS_WINDOW = 150
        self.FAIL_THRESHOLD = 5
        self.ip_log = {}
        
        self.pattern_vsftpd = re.compile(
            r"\[pid\s+(?P<pid>\d+)\]\s+"
            r"\[(?P<user>[^\]]+)\]\s+"
            r"(?P<status>FAIL|OK) LOGIN:\s+Client\s+\".*?(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\""
        )
        
        # pam_unix(ftp:auth) auth.log pattern
        self.pattern_pam = re.compile(
            r"pam_unix\(ftp:auth\):\s+authentication failure;.*rhost=(?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
        )

    def analyze(self, line):
        result = {'type': 'ftp', 'raw': line, 'alerts': [], 'events': []}
        
        ip = None
        status = None
        
        m_vsftpd = self.pattern_vsftpd.search(line)
        if m_vsftpd:
            ip = m_vsftpd.group("ip")
            status = m_vsftpd.group("status")
        else:
            m_pam = self.pattern_pam.search(line)
            if m_pam:
                ip = m_pam.group("ip")
                status = "FAIL"
                
        if not ip:
            return None

        event_ts = int(time.time())
            
        if ip not in self.ip_log:
            self.ip_log[ip] = {
                "fail_events": [],
                "last_fail_ts": None,
                "last_success_ts": None
            }
        entry = self.ip_log[ip]
        
        if status == "FAIL":
            entry["fail_events"].append(event_ts)
            entry["last_fail_ts"] = event_ts
            entry["fail_events"] = [
                t for t in entry["fail_events"] 
                if event_ts - t <= self.FAIL_WINDOW
            ]

            result['events'].append({
                "type": "ftp_auth_fail",
                "ip": ip,
                "timestamp": event_ts,
                "details": {
                    "fail_count_window": len(entry["fail_events"])
                }
            })
            
            result['alerts'].append({
                'level': 'high' if len(entry["fail_events"]) >= self.FAIL_THRESHOLD else 'medium',
                'msg': f'FTP Auth Failure from {ip}'
            })

        elif status == "OK":
            entry["last_success_ts"] = event_ts

            result['events'].append({
                "type": "ftp_auth_success",
                "ip": ip,
                "timestamp": event_ts,
                "details": {}
            })

            if len(entry["fail_events"]) >= self.FAIL_THRESHOLD:
                window = event_ts - entry["fail_events"][0]
                if window <= self.SUCCESS_WINDOW:    
                    result['events'].append({
                        "type": "ftp_bruteforce_success",
                        "ip": ip,
                        "timestamp": event_ts,
                        "details": {
                            "fail_count": len(entry["fail_events"]),
                            "window_seconds": window
                        }
                    })
                    result['alerts'].append({
                        'level': 'critical',
                        'msg': f'FTP BRUTEFORCE SUCCESS from {ip}'
                    })
                    
            entry["fail_events"].clear()
            
        return result if result['events'] else None
