#!/usr/bin/env python3

import joblib
import pandas as pd
import time
import os
import requests

model  = joblib.load('isolation_forest_model.pkl')
scaler = joblib.load('scaler.pkl')

CSV_FILE         = 'flows.csv'
PROCESSED_MARKER = '.last_processed'

_all_cols = list(scaler.feature_names_in_) if hasattr(scaler, 'feature_names_in_') else None
EXPECTED_COLS = [c for c in _all_cols if c != 'Src IP'] if _all_cols else None


from config import WHITELIST_IPS

def _read_marker():
    """Return the last processed LINE index (0-based, excludes header)."""
    if os.path.exists(PROCESSED_MARKER):
        try:
            val = open(PROCESSED_MARKER).read().strip()
            if val:
                return int(val)
        except (ValueError, IOError):
            pass
    return 0


def _write_marker(line_idx):
    with open(PROCESSED_MARKER, 'w') as f:
        f.write(str(line_idx))


def get_new_flows():
    if not os.path.exists(CSV_FILE):
        return pd.DataFrame()

    last_line = _read_marker()

    try:
        with open(CSV_FILE, 'r') as fh:
            total_lines = sum(1 for _ in fh) - 1  # subtract header

        # ADDED: If marker exceeds file size (file was rotated), reset it
        if last_line > total_lines:
            print(f"[!] Marker ({last_line}) exceeds file size ({total_lines}). Resetting.")
            _write_marker(0)
            last_line = 0

        if total_lines <= last_line:
            return pd.DataFrame()

        skip = list(range(1, last_line + 1)) if last_line > 0 else []

        df = pd.read_csv(
            CSV_FILE,
            header=0,
            skiprows=skip,
            on_bad_lines='skip',
        )

        _write_marker(last_line + len(df))
        return df

    except Exception as e:
        print(f"[!] get_new_flows error: {e}")
        return pd.DataFrame()


def score_flows(df):
    if df is None or df.empty:
        return

    df.columns = [c.strip().strip('"') for c in df.columns]

    src_ips = df['Src IP'].tolist() if 'Src IP' in df.columns else [None] * len(df)

    if EXPECTED_COLS:
        missing = [c for c in EXPECTED_COLS if c not in df.columns]
        if missing:
            print(f"[!] Missing columns vs training: {missing}")
            return
        df = df[EXPECTED_COLS]
    else:
        df = df.select_dtypes(include=['float64', 'int64'])

    for col in df.columns:
        if df[col].dtype == object:
            df[col] = df[col].str.strip().str.strip('"')
        df[col] = pd.to_numeric(df[col], errors='coerce')

    df = df.fillna(0).replace([float('inf'), float('-inf')], 0)

    if df.empty or df.shape[1] == 0:
        print("[!] No scoreable columns")
        return

    try:
        X_scaled = scaler.transform(df)
        scores = model.decision_function(X_scaled)


        for i, score in enumerate(scores):
            src_ip = src_ips[i] if i < len(src_ips) else None
            if src_ip in WHITELIST_IPS:
                print(f"[*] Skipping whitelisted IP {src_ip} – score {score:.4f}")
                continue

            if score < 0.0:   # Threshold
                print(f"[!] ANOMALY DETECTED! Score: {score:.4f} (IP: {src_ip})")
                try:
                    requests.post(
                        'http://127.0.0.1:5000/api/ml_anomaly',
                        json={'score': float(score), 'ip': src_ip if src_ip else 'unknown'},
                        timeout=1
                    )
                except:
                    pass
            else:
                print(f"[*] Normal flow. Score: {score:.4f}")
    except Exception as e:
        print(f"[!] Error scoring: {e}")


if __name__ == '__main__':
    print("[*] Live anomaly scorer started...")
    if not os.path.exists(PROCESSED_MARKER):
        _write_marker(0)

    while True:
        try:
            df = get_new_flows()
            if df is not None and not df.empty:
                score_flows(df)
            time.sleep(5)
        except KeyboardInterrupt:
            print("\n[*] Scorer shutting down.")
            break
        except Exception as e:
            print(f"[!] Scorer error: {e}")
            time.sleep(5)
