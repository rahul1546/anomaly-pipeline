import streamlit as st
import pandas as pd
import matplotlib.pyplot as plt
import datetime
import time
import math
import random
from sklearn.ensemble import IsolationForest

# Import custom logic
import pipeline 

st.set_page_config(page_title="AI Anomaly Detection Dashboard", layout="wide")
st.title("🛡️ Real-Time Network Anomaly Detection Pipeline")

# Bind state tracker
if 'ip_history' not in st.session_state:
    st.session_state.ip_history = {}
pipeline.ip_history = st.session_state.ip_history

@st.cache_resource
def train_ui_model():
    baseline_features = []
    request_types = ["GET", "POST", "PUT", "DELETE", "SSH_LOGIN"]

    # 1. Train exclusively on a clean baseline of normal operational traffic
    for _ in range(250):
        raw_log = pipeline.generate_log_event()
        
        # Create One-Hot encoded list
        one_hot_req = [1 if raw_log['request_type'] == t else 0 for t in request_types]
        
        status = raw_log['status_code']
        scaled_payload = math.log1p(raw_log['payload_size_bytes'])
        
        # In standard operations, failed counts are 0, or very rarely 1 on an accidental typo
        failed_count = 1 if status in [401, 403] and random.random() > 0.5 else 0
        
        # Combine into an 8-dimensional vector
        baseline_features.append(one_hot_req + [status, scaled_payload, failed_count])

    # Tighten contamination down to 2% to account for occasional random noise
    mod = IsolationForest(contamination=0.02, random_state=42)
    mod.fit(baseline_features)
    return mod

model = train_ui_model()
pipeline.init_database()

if 'all_vectors' not in st.session_state or 'predictions' not in st.session_state or 'log_strings' not in st.session_state:
    try:
        hist_vectors, hist_strings = pipeline.fetch_historical_anomalies()
    except Exception:
        hist_vectors, hist_strings = [], []
        
    st.session_state.all_vectors = hist_vectors if hist_vectors else []
    st.session_state.predictions = [-1] * len(st.session_state.all_vectors)
    st.session_state.log_strings = hist_strings if hist_strings else []

col1, col2, col3 = st.columns(3)
metric_total = col1.metric("Total Logs Processed", 0)
metric_normal = col2.metric("Normal Events", 0)
metric_anomalies = col3.metric("Flagged Anomalies", len(st.session_state.all_vectors))

start_button = st.button("▶️ Start Live Pipeline Monitoring")

alert_placeholder = st.empty()
left_chart_col, right_table_col = st.columns([2, 1])
chart_placeholder = left_chart_col.empty()
table_placeholder = right_table_col.empty()

if st.session_state.all_vectors and not start_button:
    alert_placeholder.info("System Status: Historical threat matrix restored from database.")
    df_vec = pd.DataFrame(st.session_state.all_vectors, columns=[
        'is_GET', 'is_POST', 'is_PUT', 'is_DELETE', 'is_SSH', 
        'Status', 'ScaledBytes', 'FailedCount'
    ])
    df_vec['Pred'] = st.session_state.predictions
    
    fig, ax = plt.subplots(figsize=(6, 3.5))
    anom_df = df_vec[df_vec['Pred'] == -1]
    ax.scatter(anom_df['FailedCount'], anom_df['ScaledBytes'], color='red', marker='X', label='Anomaly (Restored)', s=100)
    ax.set_xlabel("Failed Logins (Last 5 Sec)", fontsize=8)
    ax.set_ylabel("Log-Scaled Payload Size", fontsize=8)
    ax.set_xlim(-0.5, 9.5)
    ax.set_ylim(0, 18)
    ax.legend(loc="upper right", fontsize=7)
    ax.grid(True, linestyle='--', alpha=0.3)
    chart_placeholder.pyplot(fig)
    plt.close(fig)
    table_placeholder.text("\n".join(st.session_state.log_strings))

if start_button:
    loop_counter = 0
    total = 0
    normal = 0
    anomaly = len(st.session_state.all_vectors)
    
    while True:
        loop_counter += 1
        
        # 1. ATTACK INJECTION
        if loop_counter == 20:
            for _ in range(8):
                total += 1
                attack_log = {
                    'timestamp': datetime.datetime.now().isoformat(),
                    'ip_address': '192.168.1.99',
                    'request_type': 'SSH_LOGIN',
                    'status_code': 401,
                    'payload_size_bytes': 128
                }
                pipeline.state_tracker(attack_log, st.session_state.ip_history)
                vector = pipeline.extract_feature_vector(attack_log, st.session_state.ip_history)
                pred = model.predict([vector])[0]
                
                st.session_state.all_vectors.append(vector)
                st.session_state.predictions.append(pred)
                
                if pred == -1:
                    anomaly += 1
                    pipeline.log_anomaly_to_db(attack_log, vector[-1])
                    st.session_state.log_strings.insert(0, f"🚨 ALERT: 192.168.1.99 | SSH_LOGIN | 401 | Fails: {vector[-1]}")
                else:
                    normal += 1
                time.sleep(0.2)
            loop_counter = 0

        # 2. NORMAL TRAFFIC
        else:
            total += 1
            live_log = pipeline.generate_log_event()
            pipeline.state_tracker(live_log, st.session_state.ip_history)
            vector = pipeline.extract_feature_vector(live_log, st.session_state.ip_history)
            pred = model.predict([vector])[0]
            
            st.session_state.all_vectors.append(vector)
            st.session_state.predictions.append(pred)
            
            if pred == -1:
                anomaly += 1
                pipeline.log_anomaly_to_db(live_log, vector[-1])
                st.session_state.log_strings.insert(0, f"🚨 ALERT: {live_log['ip_address']} | {live_log['request_type']} | Fails: {vector[-1]}")
            else:
                normal += 1
            time.sleep(0.5)

        # Truncate lists to keep memory low
        st.session_state.all_vectors = st.session_state.all_vectors[-100:]
        st.session_state.predictions = st.session_state.predictions[-100:]
        st.session_state.log_strings = st.session_state.log_strings[:15]

        # 3. UPDATE METRICS & UI
        metric_total.metric("Total Logs Processed", total)
        metric_normal.metric("Normal Events", normal)
        metric_anomalies.metric("Flagged Anomalies", anomaly)

        df_vec = pd.DataFrame(st.session_state.all_vectors, columns=[
            'is_GET', 'is_POST', 'is_PUT', 'is_DELETE', 'is_SSH', 
            'Status', 'ScaledBytes', 'FailedCount'
        ])
        df_vec['Pred'] = st.session_state.predictions
        
        fig, ax = plt.subplots(figsize=(6, 3.5))
        norm_df = df_vec[df_vec['Pred'] == 1]
        anom_df = df_vec[df_vec['Pred'] == -1]
        
        ax.scatter(norm_df['FailedCount'], norm_df['ScaledBytes'], color='blue', alpha=0.3, label='Normal')
        ax.scatter(anom_df['FailedCount'], anom_df['ScaledBytes'], color='red', marker='X', s=100, label='Anomaly')
        
        ax.set_xlabel("Failed Logins (Last 5 Sec)", fontsize=8)
        ax.set_ylabel("Log-Scaled Payload Size", fontsize=8)
        ax.set_xlim(-0.5, 9.5)
        ax.set_ylim(0, 18)
        ax.legend(loc="upper right", fontsize=7)
        ax.grid(True, linestyle='--', alpha=0.3)
        
        chart_placeholder.pyplot(fig)
        plt.close(fig)
        table_placeholder.text("\n".join(st.session_state.log_strings))