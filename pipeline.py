import random
import datetime
import time
import math
from collections import deque
from sklearn.ensemble import IsolationForest
import psycopg2
from psycopg2 import OperationalError

DB_HOST = "postgres_db"
DB_NAME = "anomaly_logs"
DB_USER = "admin"
DB_PASS = "SecurityPassword2026"

ip_history = {}
REQUEST_MAP = {"GET": 0, "POST": 1, "PUT": 2, "DELETE": 3, "SSH_LOGIN": 4}
IP_POOL = [f"192.168.1.{i}" for i in range(10, 20)] + [f"172.16.0.{j}" for j in range(40, 45)] + ["10.0.0.5", "10.0.0.6"]

def init_database():
    attempts = 5
    while attempts > 0:
        try:
            conn = psycopg2.connect(
                host=DB_HOST, database=DB_NAME, user=DB_USER, password=DB_PASS
            )
            cursor = conn.cursor()
            create_table_query = """
            CREATE TABLE IF NOT EXISTS security_alerts (
                id SERIAL PRIMARY KEY,
                timestamp TIMESTAMP NOT NULL,
                ip_address VARCHAR(45) NOT NULL,
                request_type VARCHAR(15) NOT NULL,
                status_code INT NOT NULL,
                payload_size INT NOT NULL,
                failed_login_count INT NOT NULL
            );
            """
            cursor.execute(create_table_query)
            conn.commit()
            cursor.close()
            conn.close()
            print("PostgreSQL Database Initialized.")
            return
        except OperationalError as e:
            attempts -= 1
            print(f"⏳ Retrying connection ({5 - attempts}/5)...")
            time.sleep(3)
    print("❌ Failed to initialize database.")

def log_anomaly_to_db(log, failed_count):
    try:
        conn = psycopg2.connect(
            host=DB_HOST, database=DB_NAME, user=DB_USER, password=DB_PASS
        )
        cursor = conn.cursor()
        insert_query = """
        INSERT INTO security_alerts (timestamp, ip_address, request_type, status_code, payload_size, failed_login_count)
        VALUES (%s, %s, %s, %s, %s, %s);
        """
        ts_val = log['timestamp']
        if isinstance(ts_val, str):
            ts_val = datetime.datetime.fromisoformat(ts_val)

        cursor.execute(insert_query, (
            ts_val, log['ip_address'], log['request_type'], log['status_code'], 
            log['payload_size_bytes'], int(failed_count)
        ))
        conn.commit()
        cursor.close()
        conn.close()
    except Exception as e:
        print(f"❌ Failed to log anomaly: {e}")

def fetch_historical_anomalies():
    try:
        conn = psycopg2.connect(
            host=DB_HOST, database=DB_NAME, user=DB_USER, password=DB_PASS
        )
        cursor = conn.cursor()
        
        # Fixed: Added actual query execution logic
        query = "SELECT request_type, status_code, payload_size, failed_login_count, timestamp, ip_address FROM security_alerts ORDER BY timestamp DESC LIMIT 50;"
        cursor.execute(query)
        rows = cursor.fetchall()
        cursor.close()
        conn.close()
        
        historical_vectors = []
        historical_strings = []
        request_types = ["GET", "POST", "PUT", "DELETE", "SSH_LOGIN"]
        
        for row in reversed(rows):
            req_type, status, size, failed_count, ts, ip = row
            scaled_payload = math.log1p(size)
            one_hot_req = [1 if req_type == t else 0 for t in request_types]
            
            vector = one_hot_req + [status, scaled_payload, failed_count]
            historical_vectors.append(vector)
            
            log_str = f"[{ts.strftime('%H:%M:%S')}] RESTORED: {ip} | {req_type} | Fails: {failed_count}"
            historical_strings.insert(0, log_str)
            
        return historical_vectors, historical_strings
    except Exception as e:
        print(f"❌ DB Fetch Error: {e}")
        return [], []

def generate_log_event():
    ip = random.choice(IP_POOL)
    req = random.choice(list(REQUEST_MAP.keys()))
    if req == "SSH_LOGIN":
        status = random.choice([200, 401, 401, 403])
        size = random.randint(100, 500)
    else:
        status = random.choice([200, 200, 201, 400, 404])
        size = random.randint(500, 50000) if status == 200 else random.randint(100, 1500)
        
    return {
        "timestamp": datetime.datetime.now().isoformat(),
        "ip_address": ip,
        "request_type": req,
        "status_code": status,
        "payload_size_bytes": size
    }

def state_tracker(log, history_store):
    ip = log["ip_address"]
    now = datetime.datetime.fromisoformat(log["timestamp"]) if isinstance(log["timestamp"], str) else log["timestamp"]
    if ip not in history_store:
        history_store[ip] = deque()
    if log["status_code"] in [401, 403]:
        history_store[ip].append(now)
    while history_store[ip] and (now - history_store[ip][0]).total_seconds() > 5:
        history_store[ip].popleft()

def extract_feature_vector(log, history_store):
    ip = log["ip_address"]
    failed_count = len(history_store.get(ip, []))
    scaled_payload = math.log1p(log["payload_size_bytes"])
    request_types = ["GET", "POST", "PUT", "DELETE", "SSH_LOGIN"]
    one_hot_req = [1 if log['request_type'] == t else 0 for t in request_types]
    return one_hot_req + [log["status_code"], scaled_payload, failed_count]