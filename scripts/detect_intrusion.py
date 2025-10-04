import os
import time
import pandas as pd
import numpy as np
import subprocess
import asyncio
import multiprocessing
import pyshark
from tensorflow.keras.models import load_model
from sklearn.preprocessing import LabelEncoder, StandardScaler

def sniff_interface(interface, model_path, le_classes, scaler_params, conn):
    asyncio.set_event_loop(asyncio.new_event_loop())
    model = load_model(model_path)
    le = LabelEncoder()
    le.classes_ = le_classes
    sc = StandardScaler()
    sc.mean_, sc.scale_ = scaler_params
    cap = pyshark.LiveCapture(interface=interface, only_summaries=True)
    count = 0
    try:
        for pkt in cap.sniff_continuously():
            try:
                protocol = pkt.protocol
                length = float(pkt.length)
                protocol_enc = le.transform([protocol])[0]
                length_scaled = sc.transform([[length]])
                features = np.array([[length_scaled[0][0], protocol_enc]])
                prediction = model.predict(features)
                print(f"[{interface}] {protocol=}, {length=}, Pred={prediction[0][0]:.4f}")
                if prediction[0][0] > 0.5:
                    count += 1
            except Exception:
                pass
    except Exception:
        pass
    finally:
        conn.send(count)
        conn.close()

def main():
    model_path = 'models/ids_model.h5'
    df_orig = pd.read_csv('data/traffic.csv')
    df_orig['Protocol'] = df_orig['frame.protocols'].apply(lambda x: x.split(':')[-1] if pd.notnull(x) else 'UNKNOWN')
    le = LabelEncoder(); le.fit(df_orig['Protocol'])
    df_prep = pd.read_csv('data/preprocessed_traffic.csv')
    sc = StandardScaler(); sc.fit(df_prep[['Length']])
    le_classes = le.classes_
    scaler_params = (sc.mean_, sc.scale_)

    interfaces = [line.split('.',1)[0].strip() for line in subprocess.run(['tshark', '-D'], capture_output=True, text=True).stdout.strip().split('\n') if line]
    print(f"Detecting on all interfaces: {interfaces}")

    procs, pipes = [], []
    for interface in interfaces:
        parent_conn, child_conn = multiprocessing.Pipe()
        proc = multiprocessing.Process(target=sniff_interface, args=(interface, model_path, le_classes, scaler_params, child_conn))
        proc.start(); procs.append((proc, parent_conn))

    print("Running IDS for 2 minutes total...")
    time.sleep(120)
    print("Stopping all interface capture processes.")
    for proc, _ in procs:
        proc.terminate()
    time.sleep(2)  # Give processes time to exit
    for proc, _ in procs:
        if proc.is_alive():
            proc.kill()
    print("All capture processes stopped. Gathering results...")

    total_intrusions = sum(pipe.recv() if pipe.poll() else 0 for proc, pipe in procs)
    for proc, _ in procs:
        proc.join(timeout=1)
    print(f"\nRESULT: Intrusions detected in 2 min: {total_intrusions}")

if __name__ == "__main__":
    main()
