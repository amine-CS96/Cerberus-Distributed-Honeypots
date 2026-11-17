import socket
import threading
import paramiko
import requests
import uuid
from datetime import datetime, timezone
import time
import logging
from collections import defaultdict

attempt_lock = threading.Lock()
# -------- CONFIG --------
API_URL = "http://localhost:8000/api/v1/ingest"
HEALTH_URL = "http://localhost:8000/health"
SENSOR_ID = "ssh-low-ma-1"
SENSOR_LOCATION = "Agadir"
PORT = 2222

MAX_ATTEMPTS = 10
WINDOW_SECONDS = 300
BLOCK_SECONDS = 120

ip_attempts = defaultdict(list)
blocked_ips = {}
attempt_lock = threading.Lock()

HOST_KEY = paramiko.RSAKey.generate(2048)

# -------- LOGGER --------
def log(msg):
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"[{ts}] {msg}")

# -------- GEOIP --------
def get_country(ip):
    if ip == "127.0.0.1":
        return "Localhost"
    try:
        r = requests.get(f"http://ip-api.com/json/{ip}", timeout=3)
        d = r.json()
        return d.get("country", "Unknown") if d.get("status") == "success" else "Unknown"
    except:
        return "Unknown"


# -------- ATOMIC CHECK + REGISTER (fixes the race condition) --------
def check_and_register(ip):
    
    with attempt_lock:
        now = time.time()
 
        # Vérification du blocage 
        if ip in blocked_ips:
            unblock_at = blocked_ips[ip]
            if now < unblock_at:
                return "blocked", int(unblock_at - now)
            del blocked_ips[ip]
 
        # Enregistrement de la tentative
        ip_attempts[ip] = [t for t in ip_attempts[ip] if now - t <= WINDOW_SECONDS]
        ip_attempts[ip].append(now)
        count = len(ip_attempts[ip])
 
        if count >= MAX_ATTEMPTS:
            blocked_ips[ip] = now + BLOCK_SECONDS
            ip_attempts[ip] = []
            return "just_blocked", count
 
        return "ok", count
        
def heartbeat_loop():
    while True:
        try:
            requests.post("http://localhost:8000/api/v1/heartbeat",
                           json={"sensor_id": SENSOR_ID}, timeout=5)
        except:
            pass
        time.sleep(30)        
        
# -------- SSH SERVER --------
class CerberusSSHServer(paramiko.ServerInterface):

    def __init__(self, client_ip):
        self.client_ip = client_ip

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def get_allowed_auths(self, username):
        return "password"


    def check_auth_password(self, username, password):
        status, info = check_and_register(self.client_ip)
 
        if status == "blocked":
            log(f"AUTH DENIED    {self.client_ip} — blocked, {info}s remaining")
            return paramiko.AUTH_FAILED
 
        just_blocked = (status == "just_blocked")
        count = info
        level = "high" if just_blocked else "low"
        country = get_country(self.client_ip)
 
        payload = {
            "event_id": str(uuid.uuid4()),
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "sensor_id": SENSOR_ID,
            "sensor_location": SENSOR_LOCATION,
            "source_ip": self.client_ip,
            "attacker_country": country,
            "vector": "ssh",
            "interaction_level": level,
            "payload": {
                "username_attempted": username,
                "password_attempted": password,
                "commands_executed": [],
                "files_dropped": []
            }
        }

        try:
            requests.get(HEALTH_URL, timeout=5)
            r = requests.post(API_URL, json=payload, timeout=20)
            if r.status_code == 200:
                log(f"EVENT SENT     {self.client_ip} | {username}:{password} | attempt {count}/{MAX_ATTEMPTS} | {country}")
            else:
                log(f"API ERROR      [{r.status_code}] {r.text}")
        except Exception as e:
            log(f"SEND FAILED    {e}")

        if just_blocked:
            log(f"IP BLOCKED     {self.client_ip} — {BLOCK_SECONDS}s cooldown")

        return paramiko.AUTH_FAILED


# -------- CONNECTION HANDLER --------
def handle_connection(client_socket, client_addr):
    client_ip = client_addr[0]
 
    with attempt_lock:
        currently_blocked = client_ip in blocked_ips and time.time() < blocked_ips[client_ip]
    if currently_blocked:
        log(f"CONN REJECTED  {client_ip} — blocked")
        client_socket.close()
        return
 
    log(f"CONNECTION     {client_ip}:{client_addr[1]}")
 
    transport = None
    try:
        transport = paramiko.Transport(client_socket)
        transport.add_server_key(HOST_KEY)
 
        server = CerberusSSHServer(client_ip)
        transport.start_server(server=server)
 
        while transport.is_active():
            if transport.is_authenticated():
                break
            threading.Event().wait(0.5)
 
    except Exception as e:
        log(f"CONN ERROR     {client_ip} | {e}")
    finally:
        if transport:
            transport.close()
 
# -------- MAIN --------
def main():
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_socket.bind(("0.0.0.0", PORT))
    server_socket.listen(100)
    threading.Thread(target=heartbeat_loop, daemon=True).start() 
    
    print("")
    print("  Cerberus SSH Honeypot — Low Interaction")
    print("  " + "─" * 46)
    print(f"  Sensor      : {SENSOR_ID} — {SENSOR_LOCATION}")
    print(f"  Port        : {PORT}")
    print(f"  Max attempts: {MAX_ATTEMPTS} per {WINDOW_SECONDS}s window")
    print(f"  API target  : {API_URL}")
    print("  " + "─" * 46)
    print("")
    log("READY          Listening for SSH connections...")
    print("")

    try:
        while True:
            client_socket, client_addr = server_socket.accept()
            t = threading.Thread(
                target=handle_connection,
                args=(client_socket, client_addr),
                daemon=True
            )
            t.start()
    except KeyboardInterrupt:
        print("")
        log("SHUTDOWN       Honeypot stopping...")
    finally:
        server_socket.close()


if __name__ == "__main__":
    logging.getLogger("paramiko").setLevel(logging.CRITICAL)
    main()
