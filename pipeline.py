import random
import datetime
import time
import math
from collections import deque
from sklearn.ensemble import IsolationForest

IP_POOL = [
    "192.168.1.10", "192.168.1.11", "192.168.1.12", 
    "10.0.0.5", "10.0.0.6", "172.16.0.42", 
    "192.168.1.55", "192.168.1.99"
]

def generate_log_event(force_clean=False):
    now = datetime.datetime.now()
    timestamp = now.isoformat()
    ip_address  = random.choice(IP_POOL)
    request_type = random.choice(['GET','POST','PUT','DELETE','SSH_LOGIN'])
    
    if force_clean:
        status_code = 200
    else:
        status_code = random.choices([200,400,401,403,404,500],weights =[0.90,0.04,0.04,0.04,0.04,0.02])[0]

    if (request_type == 'GET') or (request_type == 'DELETE') or (request_type == 'SSH_LOGIN'):
        payload_size_bytes = random.randint(100, 2000)
    elif (request_type == 'PUT'):
        payload_size_bytes = random.randint(2000, 50000)
    else:
        payload_size_bytes = random.randint(2000, 5000000)

    log = {'timestamp':timestamp,'ip_address':ip_address,'request_type':request_type,'status_code': status_code, 'payload_size_bytes':payload_size_bytes}

    return log

# stateful stream processor
ip_history = {}
def state_tracker(log):
    if log["status_code"] == 401 or log["status_code"] == 403:
        # if list is empty or the given ip is not in the list
        if not ip_history or not(log["ip_address"] in ip_history):
            timestamp_queue = deque()
            timestamp_queue.append(datetime.datetime.fromisoformat(log["timestamp"]))
            ip_history[log["ip_address"]] = [log["ip_address"],timestamp_queue]
        else:
            # if list is not empty and ip already in the list
            if log["ip_address"] in ip_history:
                ip_history[log["ip_address"]][1] = deque(item for item in ip_history[log["ip_address"]][1] if item > (datetime.datetime.now() - datetime.timedelta(seconds = 5)))
                ip_history[log["ip_address"]][1].append(datetime.datetime.fromisoformat(log["timestamp"]))

# feature pipeline
REQUEST_MAP = {'GET': 0, 'POST': 1, 'PUT': 2, 'DELETE': 3, 'SSH_LOGIN': 4}
def extract_feature_vector(log):
    if log['ip_address'] in ip_history:
        failed_login_count_last_5 = len(ip_history[log['ip_address']][1])
    else:
        failed_login_count_last_5 = 0
    
    scaled_payload = math.log1p(log['payload_size_bytes'])
    feature_vector = [REQUEST_MAP[log['request_type']], log['status_code'], scaled_payload, failed_login_count_last_5]
    return feature_vector

print("Gathering baseline data to train the AI...")
baseline_features = []

for _ in range(200):
    raw_log = generate_log_event()
    state_tracker(raw_log)
    vector = extract_feature_vector(raw_log)
    baseline_features.append(vector)

model = IsolationForest(contamination=0.01, random_state=42)

model.fit(baseline_features)
print("Training complete! Starting real-time monitoring...\n")
loop_counter = 0
try:
    while True:
        loop_counter += 1
        
        #SYNTHETIC ATTACK INJECTION LOGIC
        if loop_counter == 20:
            print("\n[SECURITY WARNING] Malicious script starting brute-force attack...")
            
            # Simulate a rapid burst of 8 failed logins from a single attacker IP
            for _ in range(8):
                attack_log = {
                    'timestamp': datetime.datetime.now().isoformat(),
                    'ip_address': '192.168.1.99',  # The designated attacker IP
                    'request_type': 'SSH_LOGIN',
                    'status_code': 401,
                    'payload_size_bytes': 128
                }
                
                # Feed the attack log into your pipeline
                state_tracker(attack_log)
                attack_vector = extract_feature_vector(attack_log)
                
                prediction = model.predict([attack_vector])[0]
                if prediction == -1:
                    print(f"AI ALERT: Detected Anomaly on IP {attack_log['ip_address']}! Vector: {attack_vector}")
                else:
                    print(f"Traffic Normal: {attack_vector}")
                    
                time.sleep(0.2) # High speed attack pace
            
            print("Brute-force simulation finished. Resuming normal traffic...\n")
            loop_counter = 0 # Reset counter to cycle normal traffic again
            
        #NORMAL TRAFFIC LOGIC
        else:
            live_log = generate_log_event()
            state_tracker(live_log)
            live_vector = extract_feature_vector(live_log)
            
            prediction = model.predict([live_vector])[0]
            
            if prediction == -1:
                print(f"AI ALERT: Detected Anomaly! Vector: {live_vector}")
            else:
                print(f"Traffic Normal: {live_vector}")
                
            time.sleep(0.5)

except KeyboardInterrupt:
    print("\nMonitoring stopped by user.")
