import json
import uuid
import requests
import signal
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
import re

# -------- CONFIG --------
COWRIE_LOG    = "/home/cowrie/cowrie/var/log/cowrie/cowrie.json"
API_URL       = "http://localhost:8000/api/v1/ingest"
HEALTH_URL    = "http://localhost:8000/health"
SENSOR_ID     = "ssh-cowrie-ma-1"
SENSOR_LOCATION = "Agadir"

# -------- GEOIP --------
def get_country(ip):
    if ip in ("127.0.0.1", "::1", "localhost"):
        return "Localhost"
    try:
        r = requests.get(f"http://ip-api.com/json/{ip}", timeout=3)
        d = r.json()
        return d.get("country", "Unknown") if d.get("status") == "success" else "Unknown"
    except:
        return "Unknown"

def heartbeat_loop():
    while True:
        try:
            requests.post("http://localhost:8000/api/v1/heartbeat",
                           json={"sensor_id": SENSOR_ID}, timeout=5)
        except:
            pass
        time.sleep(30)
        
# -------- DETECT FILES --------
def detect_files(commands):
    files = []
    for cmd in commands:
        if cmd.strip().startswith(("wget ", "curl ")):
            m = re.search(r'https?://\S+', cmd)
            if m:
                f = re.sub(r'[?#].*', '', m.group(0).split("/")[-1])
                if f and "." in f and f not in files:
                    files.append(f)
    return files

# -------- SEND EVENT --------
def send_event(data, event_type="session_report"):
    ip       = data.get("src_ip", "Unknown")
    username = data.get("username", "")
    password = data.get("password", "")
    commands = data.get("commands", [])
    files    = detect_files(commands)
    country  = get_country(ip)

    if event_type == "login_alert":
        level = "shell"
    elif event_type == "login_failed":    
        level = "login_failed"
    elif files:
        level = "high"
    elif len(commands) > 5:
        level = "medium"
    elif len(commands) > 0:
        level = "low"
    else:
        level = "low"

    payload = {
        "event_id":          str(uuid.uuid4()),
        "timestamp":         datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sensor_id":         SENSOR_ID,
        "sensor_location":   SENSOR_LOCATION,
        "source_ip":         ip,
        "attacker_country":  country,
        "vector":            "ssh",
        "interaction_level": level,
        "payload": {
            "username_attempted": username,
            "password_attempted": password,
            "commands_executed":  commands,
            "files_dropped":      files
        }
    }

    try:
        requests.get(HEALTH_URL, timeout=5)
        r = requests.post(API_URL, json=payload, timeout=20)
        if r.status_code == 200:
            log(f"EVENT SENT    [{event_type:<14}] {ip} | {username}:{password} | cmds:{len(commands)} | files:{files} | {country}")
        else:
            log(f"API ERROR     [{r.status_code}] {r.text}")
    except Exception as e:
        log(f"SEND FAILED   {e}")

# -------- LOGGER --------
def log(msg):
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"[{ts}] {msg}")

# -------- SHUTDOWN --------
running = True
proc    = None

def handle_shutdown(signum, frame):
    global running
    log("SHUTDOWN      Bridge stopping...")
    running = False
    if proc:
        proc.terminate()
    sys.exit(0)

signal.signal(signal.SIGINT, handle_shutdown)
signal.signal(signal.SIGTERM, handle_shutdown)

# -------- MAIN --------
def main():
    global proc

    log_path = Path(COWRIE_LOG)
    if not log_path.exists():
        log(f"ERROR         Log file not found: {COWRIE_LOG}")
        sys.exit(1)

    print(f"")
    print(f"  Cerberus Cowrie Bridge v5.0")
    print(f"  {'─' * 46}")
    print(f"  Log source  : {COWRIE_LOG}")
    print(f"  API target  : {API_URL}")
    print(f"  Sensor      : {SENSOR_ID} — {SENSOR_LOCATION}")
    print(f"  {'─' * 46}")
    print(f"")

    sessions = {}

    # tail -F -n 0 : suit le fichier en temps réel
    # -n 0 = ignore les lignes existantes, lit uniquement les nouvelles
    # -F   = suit même si le fichier est rotaté
    proc = subprocess.Popen(
        ["tail", "-F", "-n", "0", COWRIE_LOG],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True
    )

    threading.Thread(target=heartbeat_loop, daemon=True).start()
    
    log("READY         Listening for Cowrie events...")
    print("")

    for line in proc.stdout:
        if not running:
            break

        line = line.strip()
        if not line:
            continue

        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue

        eid     = event.get("eventid", "")
        session = event.get("session", "")
        src_ip  = event.get("src_ip", "")

        # -------- LOGIN SUCCESS --------
        if eid == "cowrie.login.success":
            user = event.get("username", "")
            pwd  = event.get("password", "")
            sessions[session] = {
                "src_ip":   src_ip,
                "username": user,
                "password": pwd,
                "commands": []
            }
            log(f"LOGIN SUCCESS  {src_ip} | {user}:{pwd}")
            send_event(sessions[session], event_type="login_alert")

        # -------- LOGIN FAILED --------
        elif eid == "cowrie.login.failed":
            user = event.get("username", "")
            pwd  = event.get("password", "")
            if not pwd or not pwd.strip():
                continue
            log(f"LOGIN FAILED   {src_ip} | {user}:{pwd}")
            send_event({
                "src_ip": src_ip, "username": user,
                "password": pwd,  "commands": []
            }, event_type="login_failed")

        # -------- COMMAND INPUT --------
        elif eid == "cowrie.command.input":
            if session in sessions:
                cmd = event.get("input", "").strip()
                if cmd:
                    sessions[session]["commands"].append(cmd)
                    log(f"COMMAND        {src_ip} > {cmd}")

        # -------- FILE DOWNLOAD --------
        elif eid in ("cowrie.session.file_download",
                     "cowrie.session.file_download.failed"):
            if session in sessions:
                url = event.get("url", "")
                if url:
                    cmd = f"wget {url}"
                    if cmd not in sessions[session]["commands"]:
                        sessions[session]["commands"].append(cmd)
                    log(f"FILE DOWNLOAD  {src_ip} < {url.split('/')[-1]}")

        # -------- SESSION CLOSED --------
        elif eid == "cowrie.session.closed":
            if session in sessions:
                sess  = sessions[session]
                cmds  = sess["commands"]
                files = detect_files(cmds)
                log(f"SESSION END    {sess['src_ip']} | cmds:{len(cmds)} | files:{files}")
                send_event(sess, event_type="session_report")
                del sessions[session]

if __name__ == "__main__":
    main()
