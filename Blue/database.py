import sqlite3
import time
import json
import os

DB_PATH = os.path.join(os.path.dirname(__file__), "logs.db")

def init_db():
    """Initialize the database"""
    conn = sqlite3.connect(DB_PATH, timeout=15.0)
    cursor = conn.cursor()

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS raw_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp REAL NOT NULL,
            raw_text TEXT NOT NULL
        )
    ''')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_raw_logs_timestamp ON raw_logs(timestamp)')

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            type TEXT NOT NULL,
            timestamp REAL NOT NULL,
            ip TEXT NOT NULL,
            details TEXT
        )
    ''')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_events_type ON events(type)')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_events_ip ON events(ip)')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp)')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_events_id ON events(id)')

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp REAL NOT NULL,
            ip TEXT NOT NULL,
            state TEXT NOT NULL,
            score INTEGER NOT NULL,
            trigger_event_type TEXT
        )
    ''')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp)')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_alerts_ip ON alerts(ip)')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_alerts_state ON alerts(state)')

    conn.commit()
    conn.close()

def log_raw(raw_text):
    conn = sqlite3.connect(DB_PATH, timeout=15.0)
    cursor = conn.cursor()
    cursor.execute('''
        INSERT INTO raw_logs (timestamp, raw_text)
        VALUES (?, ?)
    ''', (time.time(), raw_text))
    conn.commit()
    conn.close()

def log_event(event):
    conn = sqlite3.connect(DB_PATH, timeout=15.0)
    cursor = conn.cursor()
    cursor.execute('''
        INSERT INTO events (type, timestamp, ip, details)
        VALUES (?, ?, ?, ?)
    ''', (
        event.get("type"),
        event.get("timestamp", time.time()),
        event.get("ip", "unknown"),
        json.dumps(event.get("details", {}))
    ))
    conn.commit()
    conn.close()

def log_alert(ip, state, score, event_type):
    conn = sqlite3.connect(DB_PATH, timeout=15.0)
    cursor = conn.cursor()
    cursor.execute('''
        INSERT INTO alerts (timestamp, ip, state, score, trigger_event_type)
        VALUES (?, ?, ?, ?, ?)
    ''', (
        time.time(),
        ip,
        state,
        score,
        event_type
    ))
    conn.commit()
    conn.close()

def get_unprocessed_events(last_id):
    """Retrieve new events starting from last_id."""
    conn = sqlite3.connect(DB_PATH, timeout=15.0)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute(
        'SELECT * FROM events WHERE id > ? ORDER BY id ASC',
        (last_id,)
    )
    rows = cursor.fetchall()
    conn.close()

    events = []
    for r in rows:
        events.append({
            "id": r["id"],
            "type": r["type"],
            "timestamp": r["timestamp"],
            "ip": r["ip"],
            "details": json.loads(r["details"]) if r["details"] else {}
        })
    return events


def get_stats():
    conn = sqlite3.connect(DB_PATH, timeout=15.0)
    cursor = conn.cursor()

    stats = {}

    cursor.execute('SELECT COUNT(*) FROM events')
    stats['total_events'] = cursor.fetchone()[0]

    cursor.execute('SELECT type, COUNT(*) FROM events GROUP BY type')
    stats['events_by_type'] = dict(cursor.fetchall())

    cursor.execute('SELECT COUNT(*) FROM alerts')
    stats['total_alerts'] = cursor.fetchone()[0]

    cursor.execute('SELECT COUNT(DISTINCT ip) FROM events')
    stats['unique_ips'] = cursor.fetchone()[0]

    conn.close()
    return stats

# Initialize database when module is imported
init_db()
