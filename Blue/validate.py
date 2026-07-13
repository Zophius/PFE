# Aligned with feature_extractor.py (18 numeric features) and live_scorer.py (threshold 0.0)

import pandas as pd
import joblib
import numpy as np

model  = joblib.load('isolation_forest_model.pkl')
scaler = joblib.load('scaler.pkl')

# Derive the exact 18 feature columns the scaler was trained on.
# StandardScaler stores feature_names_in_ when fit on a DataFrame.
if hasattr(scaler, 'feature_names_in_'):
    EXPECTED_COLS = list(scaler.feature_names_in_)
else:
    # Fallback: the 18 numeric columns produced by feature_extractor.py
    EXPECTED_COLS = [
        'Flow Duration',
        'Total Fwd Packets',
        'Total Bwd Packets',
        'Total Length of Fwd Packets',
        'Total Length of Bwd Packets',
        'Fwd Packet Length Mean',
        'Bwd Packet Length Mean',
        'Flow Bytes/s',
        'Flow Packets/s',
        'Fwd IAT Mean',
        'Fwd IAT Std',
        'Bwd IAT Mean',
        'SYN Flag Count',
        'ACK Flag Count',
        'RST Flag Count',
        'PSH Flag Count',
        'Average Packet Size',
        'Fwd Header Length',
    ]

df = pd.read_csv('flows_clean.csv')

# Strip any whitespace from column names
df.columns = [c.strip().strip('"') for c in df.columns]

# Drop the 'Src IP' passthrough column if present
if 'Src IP' in df.columns:
    df = df.drop(columns=['Src IP'])

# Keep only numeric types
df = df.select_dtypes(include=['float64', 'int64', 'float32', 'int32'])

# Align columns to the scaler's expected feature set (order matters for transform)
missing = [c for c in EXPECTED_COLS if c not in df.columns]
if missing:
    raise ValueError(
        f"[!] Column mismatch — the following features expected by the scaler are "
        f"absent from flows_clean.csv:\n    {missing}\n"
        f"    Available columns: {list(df.columns)}"
    )

df = df[EXPECTED_COLS]

# Sanitise: replace infinities and NaNs with 0 (same policy as live_scorer.py)
df = df.replace([np.inf, -np.inf], 0).fillna(0)

X = scaler.transform(df)

scores    = model.decision_function(X)

THRESHOLD = 0.0 
anomalies = scores < THRESHOLD

print(f"Total flows:      {len(df)}")
print(f"Features used:    {len(EXPECTED_COLS)}")
print(f"Decision thresh:  {THRESHOLD}")
print(f"Flagged anomaly:  {anomalies.sum()} ({100 * anomalies.mean():.2f}%)")
print(f"Score range:      {scores.min():.4f}  to  {scores.max():.4f}")
print(f"Score mean:       {scores.mean():.4f}")
print(f"Score std:        {scores.std():.4f}")
