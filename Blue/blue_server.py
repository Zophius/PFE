#!/usr/bin/env python3
import socket
import json
import time
import sys
from flask import Flask, render_template, jsonify, request, send_from_directory
from flask_socketio import SocketIO, emit
from ssh_analyzer import SSHAnalyzer
from http_analyzer import HTTPAnalyzer
from ftp_analyzer import FTPAnalyzer
from correlation_eng import CorrelationEngine
from database import log_raw, log_event, get_unprocessed_events, get_stats
from ips import IPSEngine

app = Flask(__name__)
app.config['SECRET_KEY'] = 'blue_team'
socketio = SocketIO(app, async_mode='threading', cors_allowed_origins="*")

import logging
log = logging.getLogger('werkzeug')
log.setLevel(logging.ERROR)

print("[*] Initializing analyzers...")
ssh_analyzer = SSHAnalyzer()
http_analyzer = HTTPAnalyzer()
ftp_analyzer = FTPAnalyzer()

print("[*] Initializing correlation engine...")
correlator = CorrelationEngine()

print("[*] Initializing IPS engine...")
def _ips_notify(msg, level):
    socketio.emit('correlated_alert', {
        'time': time.strftime('%H:%M:%S'),
        'msg':  msg,
        'level': level,
    })
ips_engine = IPSEngine(correlator, _ips_notify)

stats = {
    'logs_received': 0,
    'events_generated': 0,
    'alerts_generated': 0,
    'start_time': time.time()
}

alert_counts = {
    'rate_anomaly':  0,
    'auth_failure':  0,
    'auth_success':  0,
    'sensitive_op':  0,
    'anomaly_flag':  0
}

from config import WHITELIST_IPS


def process_log_line(line):
    """Route log line to appropriate analyzer and write to DB."""
    line = line.strip()
    if not line:
        return

    stats['logs_received'] += 1

    try:
        log_raw(line)
    except Exception as e:
        print(f"[!] Error logging raw line: {e}")

    result = None

    try:
        if 'sshd' in line:
            result = ssh_analyzer.analyze(line)
        elif 'apache' in line.lower() or 'access.log' in line or 'HTTP/' in line:
            result = http_analyzer.analyze(line)
        elif 'LOGIN:' in line or 'vsftpd' in line or 'ftpd' in line:
            result = ftp_analyzer.analyze(line)
    except Exception as e:
        print(f"[!] Error analyzing line: {e}")
        print(f"[!] Line: {line[:100]}...")
        return

    if result and result.get('events'):
        for event in result['events']:
            try:
                event['timestamp'] = time.time()
                event['details']['raw'] = line
                log_event(event)
                stats['events_generated'] += 1

                e_type = event['type']
                if 'fail' in e_type:
                    alert_counts['auth_failure'] += 1
                elif 'success' in e_type and 'brute' not in e_type:
                    alert_counts['auth_success'] += 1
                elif 'sensitive' in e_type:
                    alert_counts['sensitive_op'] += 1
                elif 'shell' in e_type or 'enum' in e_type:
                    alert_counts['rate_anomaly'] += 1

                socketio.emit('alert_update', alert_counts)

            except Exception as e:
                print(f"[!] Error logging event: {e}")


def tcp_log_receiver():
    host = '0.0.0.0'
    port = 9999

    try:
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((host, port))
        server.listen(5)
        print(f"[*] Listening for logs on {host}:{port}")
    except Exception as e:
        print(f"[!] Failed to start TCP server: {e}")
        sys.exit(1)

    while True:
        try:
            client_sock, addr = server.accept()
            print(f"[+] Connection from {addr}")
            socketio.start_background_task(handle_client, client_sock, addr)
        except Exception as e:
            print(f"[!] Server error: {e}")
            time.sleep(1)

def handle_client(client_sock, addr):
    with client_sock:
        try:
            f = client_sock.makefile('r', encoding='utf-8', errors='ignore')
            for line in f:
                process_log_line(line)
        except Exception as e:
            print(f"[!] Error handling client {addr}: {e}")
        finally:
            print(f"[-] Connection from {addr} closed")

def correlation_loop():
    print("[*] Starting correlation engine...")
    while True:
        try:
            events = get_unprocessed_events(correlator.last_processed_id)

            for event in events:
                if event['type'] in [
                    'ssh_auth_fail', 'ftp_auth_fail',
                    'ssh_bruteforce_success', 'ftp_bruteforce_success',
                    'ssh_auth_success', 'ftp_auth_success',
                    'web_enum_detected', 'web_exploit_attempt'
                ]:
                    raw_text = event.get('details', {}).get('raw', f"[{event['type']}] from {event['ip']}")
                    log_entry = {
                        'time': time.strftime('%H:%M:%S', time.localtime(event['timestamp'])),
                        'raw': raw_text,
                        'alerts': []
                    }

                    if 'fail' in event['type'] or 'bruteforce' in event['type'] or 'web' in event['type']:
                        log_entry['alerts'].append({
                            'level': 'high',
                            'msg': event['type']
                        })

                    socketio.emit('new_log', log_entry)

            decay_alerts = correlator.decay_scores()
            for alert in decay_alerts:
                alert_doc = {
                    'time': time.strftime('%H:%M:%S'),
                    'msg': alert['msg'],
                    'level': alert.get('level', 'warning'),
                }
                socketio.emit('correlated_alert', alert_doc)
                stats['alerts_generated'] += 1

            if events:
                new_alerts = correlator.process_events(events)
                for alert in new_alerts:
                    alert_doc = {
                        'time': time.strftime('%H:%M:%S'),
                        'msg': alert['msg'],
                        'level': alert.get('level', 'high'),
                    }
                    socketio.emit('correlated_alert', alert_doc)
                    stats['alerts_generated'] += 1

                    # IPS: rule-based intruder confirmation alone is enough to act
                    if alert.get('state') == 'intruder':
                        socketio.start_background_task(
                            ips_engine.report_intruder, alert.get('ip', 'unknown')
                        )

            states_snapshot = {
                ip: data['state']
                for ip, data in correlator.state.items()
                if data['state'] != 'normal'
            }
            socketio.emit('state_update', states_snapshot)

        except Exception as e:
            print(f"[!] Correlation loop error: {e}")

        socketio.sleep(2)

@app.route('/')
def index():
    """Serve the dashboard."""
    try:
        with open('dashboard.html', 'r') as f:
            return f.read()
    except FileNotFoundError:
        return "<h1>Error: dashboard.html not found</h1>", 404

def compute_ml_rating(corr_score, ml_hit_count, state):
    base = min(7, corr_score / 4)
    boost = min(2, ml_hit_count // 2)
    state_mod = {'intruder': 1, 'suspicious': 0.5, 'normal': 0}.get(state, 0)
    rating = base + boost + state_mod
    return min(10, max(1, int(rating)))

@app.route('/api/ml_anomaly', methods=['POST'])
def api_ml_anomaly():
    """Receive ML anomaly score from live_scorer.py"""
    data = request.json
    if not data or 'score' not in data:
        return jsonify({"error": "Missing score"}), 400

    score = data['score']
    ip    = data.get('ip', 'unknown')

    if ip in WHITELIST_IPS:
        return jsonify({"status": "ignored - whitelisted IP"}), 200

    corr_data = correlator.state.get(ip, {})
    corr_score = corr_data.get('score', 0)
    state = corr_data.get('state', 'normal')

    ml_hit_count = ips_engine.get_ml_hit_count(ip)

    rating = compute_ml_rating(corr_score, ml_hit_count, state)

    socketio.emit('correlated_alert', {
        'time':   time.strftime('%H:%M:%S'),
        'msg':    f"[ML] Anomaly detected from {ip} (rating: {rating}/10)",
        'level':  'ml-alert',
        'rating': rating,
        'ip':     ip
    })
    alert_counts['anomaly_flag'] += 1
    socketio.emit('alert_update', alert_counts)

    if ip != 'unknown':
        socketio.start_background_task(ips_engine.report_ml_anomaly, ip, score)

    return jsonify({"status": "received"}), 200

@app.route('/api/stats')
def api_stats():
    """API endpoint for statistics."""
    db_stats = get_stats()
    uptime = time.time() - stats['start_time']

    return jsonify({
        'uptime_seconds': uptime,
        'logs_received': stats['logs_received'],
        'events_generated': stats['events_generated'],
        'alerts_generated': stats['alerts_generated'],
        'database': db_stats,
        'correlation_state': {
            'tracked_ips': len(correlator.state),
            'intruders': sum(1 for d in correlator.state.values() if d['state'] == 'intruder'),
            'suspicious': sum(1 for d in correlator.state.values() if d['state'] == 'suspicious')
        },
        'ips': ips_engine.status()
    })

@socketio.on('connect')
def handle_connect():
    print(f"[+] Dashboard client connected")
    try:
        import sqlite3
        from database import DB_PATH
        conn = sqlite3.connect(DB_PATH, timeout=15.0)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        try:
            cursor.execute('''
                SELECT * FROM events
                WHERE type IN ('ssh_auth_fail', 'ftp_auth_fail', 'ssh_auth_success',
                              'ftp_auth_success', 'ssh_bruteforce_success', 'ftp_bruteforce_success')
                ORDER BY id DESC LIMIT 100
            ''')
            rows = cursor.fetchall()

            logs = []
            for r in rows:
                event = {
                    "type": r["type"],
                    "timestamp": r["timestamp"],
                    "ip": r["ip"],
                    "details": json.loads(r["details"]) if r["details"] else {}
                }

                raw_text = event.get('details', {}).get('raw', f"[{event['type']}] from {event['ip']}")

                logs.append({
                    'time': time.strftime('%H:%M:%S', time.localtime(event['timestamp'])),
                    'raw': raw_text,
                    'alerts': [{'level': 'high', 'msg': event['type']}] if 'fail' in event['type'] or 'bruteforce' in event['type'] else []
                })

            logs.reverse()
            emit('initial_logs', logs)
            handle_get_scores()

            cursor.execute("SELECT * FROM alerts ORDER BY id ASC LIMIT 20")
            alerts_rows = cursor.fetchall()
            for r in alerts_rows:
                a = {
                    'time': time.strftime('%H:%M:%S', time.localtime(r['timestamp'])),
                    'msg': f"{r['state'].upper()} alert for {r['ip']}: triggered by {r['trigger_event_type']} (Score: {r['score']})",
                    'level': 'critical' if r['state'] == 'intruder' else 'warning',
                }
                emit('correlated_alert', a)

        finally:
            conn.close()

    except Exception as e:
        print(f"[!] Error sending initial data: {e}")

@socketio.on('get_scores')
def handle_get_scores():
    scores_snapshot = {
        ip: data['score']
        for ip, data in correlator.state.items()
    }
    emit('scores_snapshot', scores_snapshot)

@socketio.on('execute_action')
def handle_action(data):
    action = data.get('action')
    target = data.get('target')

    print(f"[*] Executing action: {action} on {target}")

    try:
        result = execute_on_metasploitable(action, target)
        emit('action_result', {
            'action': action,
            'target': target,
            'result': result
        })
    except Exception as e:
        emit('action_result', {
            'action': action,
            'target': target,
            'result': f'Error: {str(e)}'
        })

def execute_on_metasploitable(action, target):
    import subprocess

    host = "msfadmin@192.168.56.107"
    password = "msfadmin"
    ssh_opts = "-o StrictHostKeyChecking=no -o HostKeyAlgorithms=+ssh-rsa -o PubkeyAcceptedAlgorithms=+ssh-rsa -o KexAlgorithms=+diffie-hellman-group1-sha1"
    if action == 'ban_ip':
        cmd = f'sshpass -p {password} ssh {ssh_opts} {host} "echo {password} | sudo -S iptables -A INPUT -s {target} -j DROP"'
    elif action == 'unban_ip':
        cmd = f'sshpass -p {password} ssh {ssh_opts} {host} "echo {password} | sudo -S iptables -D INPUT -s {target} -j DROP"'
    elif action == 'list_iptables':
        cmd = f'sshpass -p {password} ssh {ssh_opts} {host} "echo {password} | sudo -S iptables -L -n | head -n 15"'
    elif action == 'close_port':
        if target == '22':
            return "Blocking SSH port 22 is disabled to maintain remote administration access."
        cmd = f'sshpass -p {password} ssh {ssh_opts} {host} "echo {password} | sudo -S iptables -A INPUT -p tcp --dport {target} -j DROP"'
    elif action == 'open_port':
        cmd = f'sshpass -p {password} ssh {ssh_opts} {host} "echo {password} | sudo -S iptables -D INPUT -p tcp --dport {target} -j DROP"'
    else:
        return f"Unknown action: {action}"

    try:
        res = subprocess.run(cmd, shell=True, check=True, timeout=15, capture_output=True, text=True)
        if action == 'list_iptables':
            return res.stdout.strip()
        return f"Success: {action} executed" + (f" on {target}" if target else "")
    except subprocess.CalledProcessError as e:
        return f"Error (exit {e.returncode}): {e.stderr}"
    except Exception as e:
        return f"SSH Error: {str(e)}"

if __name__ == '__main__':
    print("=" * 60)
    print("🛡️  Blue Team - SIEM")
    print("=" * 60)
    print("[*] Initializing system...")

    socketio.start_background_task(tcp_log_receiver)
    socketio.start_background_task(correlation_loop)

    print("[*] Starting web dashboard on http://0.0.0.0:5000")
    print("=" * 60)

    socketio.run(app, host='0.0.0.0', port=5000, debug=False)
