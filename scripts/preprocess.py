import os
import pandas as pd
from sklearn.preprocessing import LabelEncoder, StandardScaler

csv_file = 'data/traffic.csv'
if not os.path.exists(csv_file):
    print(f"ERROR: Expected CSV '{csv_file}' not found. Run extract_features.py first.")
    exit(1)

df = pd.read_csv(csv_file)
if df.empty:
    print(f"ERROR: {csv_file} is empty. Capture more traffic.")
    exit(1)

if 'frame.protocols' not in df.columns:
    print("ERROR: Expected 'frame.protocols' column missing in CSV")
    exit(1)

df['Protocol'] = df['frame.protocols'].apply(lambda x: x.split(':')[-1] if pd.notnull(x) else 'UNKNOWN')
if 'frame.len' not in df.columns:
    print("ERROR: Expected 'frame.len' column missing in CSV")
    exit(1)

df['Length'] = pd.to_numeric(df['frame.len'], errors='coerce')
df.dropna(subset=['Length'], inplace=True)

le = LabelEncoder()
df['Protocol_encoded'] = le.fit_transform(df['Protocol'])

sc = StandardScaler()
df['Length'] = sc.fit_transform(df[['Length']])

df['Malicious'] = 0  # Dummy label (replace with actual if available)
df.to_csv('data/preprocessed_traffic.csv', index=False)
print(f"Preprocessing done. {len(df)} packets ready for training.")
