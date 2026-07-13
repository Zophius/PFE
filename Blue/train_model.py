#!/usr/bin/env python3

import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
import joblib

df = pd.read_csv('flows_clean.csv')
# Drop any non-numeric columns that may have slipped in
df = df.select_dtypes(include=['float64', 'int64'])
print(f"[*] Loaded {len(df)} benign flows with {df.shape[1]} features")

scaler = StandardScaler()
X_scaled = scaler.fit_transform(df)

model = IsolationForest(
    n_estimators=100,
    contamination=0.001,   # very low - clean flow
    random_state=42,
    n_jobs=-1
)
model.fit(X_scaled)

joblib.dump(model, 'isolation_forest_model.pkl')
joblib.dump(scaler, 'scaler.pkl')

print("[*] Model and scaler saved.")
