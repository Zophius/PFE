import re
import time
from datetime import datetime

class HTTPAnalyzer:
    def __init__(self):
        self.ENUM_WINDOW = 60
        self.ENUM_THRESHOLD = 10 
        
        self.EXPLOIT_SIGNATURES = [
            (r"(?i)(union\s+select|select\s+.*\s+from|'\s*or\s*1\s*=\s*1|and\s+\d+=\d+|extractvalue\(.*concat\()", "SQL Injection"),
            (r"(\.\./\.\./|\.\.\\\.\.\\|/etc/passwd)", "Path Traversal"),
            (r"(<script>|javascript:|onerror=)", "Cross-Site Scripting (XSS)")
        ]
        
        self.ip_404_logs = {}
        
        self.pattern = re.compile(
            r'^(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+'
            r'\S+\s+\S+\s+'
            r'\[(?P<timestamp>[^\]]+)\]\s+'
            r'"(?P<method>[A-Z]+)\s+(?P<url>[^\s]+)\s+HTTP/\d+\.\d+"\s+'
            r'(?P<status>\d{3})\s+\d+\s+"[^"]*"\s+"[^"]*"'
        )

    def analyze(self, line):
        result = {'type': 'http', 'raw': line, 'alerts': [], 'events': []}
        
        match = self.pattern.search(line)
        if not match:
            return None
            
        ip = match.group("ip")
        status = int(match.group("status"))
        url = match.group("url")
        
        try:
            time_str = match.group("timestamp").split(" ")[0]
            event_ts = int(datetime.strptime(time_str, "%d/%b/%Y:%H:%M:%S").timestamp())
        except ValueError:
            event_ts = int(time.time())

        import urllib.parse
        decoded_url = urllib.parse.unquote(url)

        exploit_found = False
        for sig, name in self.EXPLOIT_SIGNATURES:
            if re.search(sig, decoded_url):
                result['events'].append({
                    "type": "web_exploit_attempt", 
                    "ip": ip, 
                    "timestamp": event_ts,
                    "details": {"url": url, "signature": name, "status": status}
                })
                result['alerts'].append({
                    'level': 'critical',
                    'msg': f'Web Exploit ({name}) detected from {ip}'
                })
                exploit_found = True
                break
                
        if exploit_found:
            return result
            
        if status in (404, 403, 500):
            if ip not in self.ip_404_logs:
                self.ip_404_logs[ip] = []
                
            self.ip_404_logs[ip].append(event_ts)
            
            self.ip_404_logs[ip] = [t for t in self.ip_404_logs[ip] if event_ts - t <= self.ENUM_WINDOW]
            
            if len(self.ip_404_logs[ip]) >= self.ENUM_THRESHOLD:
                result['events'].append({
                    "type": "web_enum_detected", 
                    "ip": ip, 
                    "timestamp": event_ts,
                    "details": {"404_count": len(self.ip_404_logs[ip]), "window_seconds": self.ENUM_WINDOW}
                })
                result['alerts'].append({
                    'level': 'high',
                    'msg': f'Web Enumeration (Dirb) detected from {ip}'
                })
                
                self.ip_404_logs[ip].clear()

        return result if result['events'] else None
