import socket
import threading
import requests
import uuid
import base64
from datetime import datetime, timezone
import time
from collections import defaultdict

attempt_lock = threading.Lock()

# -------- CONFIG --------
API_URL = "http://localhost:8000/api/v1/ingest"
HEALTH_URL = "http://localhost:8000/health"
SENSOR_ID = "smtp-ma-1"
SENSOR_LOCATION = "Agadir"
PORT = 2525

MAX_ATTEMPTS = 10
WINDOW_SECONDS = 300
BLOCK_SECONDS = 120

ip_attempts = defaultdict(list)
blocked_ips = {}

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

# -------- IP BLOCKING --------
def is_ip_blocked(ip):
    with attempt_lock:
        now = time.time()
        if ip in blocked_ips:
            unblock_at = blocked_ips[ip]
            if now < unblock_at:
                return True, int(unblock_at - now)
            del blocked_ips[ip]
        return False, 0

def register_attempt(ip):
    with attempt_lock:
        now = time.time()
        ip_attempts[ip] = [t for t in ip_attempts[ip] if now - t <= WINDOW_SECONDS]
        ip_attempts[ip].append(now)
        count = len(ip_attempts[ip])
        if count >= MAX_ATTEMPTS:
            blocked_ips[ip] = now + BLOCK_SECONDS
            ip_attempts[ip] = []
            return True, count
        return False, count

# -------- HEARTBEAT --------
def heartbeat_loop():
    while True:
        try:
            requests.post("http://localhost:8000/api/v1/heartbeat",
                           json={"sensor_id": SENSOR_ID}, timeout=5)
        except:
            pass
        time.sleep(30)

# -------- SEND EVENT --------
def send_event(ip, username, password, mail_from, rcpt_to, body):
    blocked, remaining = is_ip_blocked(ip)
    if blocked:
        log(f"BLOCKED        {ip} — denied, {remaining}s remaining")
        return

    country = get_country(ip)
    just_blocked, count = register_attempt(ip)
    level = "high" if just_blocked else "low"

    commands = []
    if mail_from:
        commands.append(f"MAIL FROM: {mail_from}")
    if rcpt_to:
        commands.append(f"RCPT TO: {rcpt_to}")
    if body:
        commands.append(f"DATA: {' '.join(body)[:500]}")

    payload = {
        "event_id": str(uuid.uuid4()),
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sensor_id": SENSOR_ID,
        "sensor_location": SENSOR_LOCATION,
        "source_ip": ip,
        "attacker_country": country,
        "vector": "smtp",
        "interaction_level": level,
        "payload": {
            "username_attempted": username,
            "password_attempted": password,
            "commands_executed": commands,
            "files_dropped": []
        }
    }

    try:
        requests.get(HEALTH_URL, timeout=5)
        r = requests.post(API_URL, json=payload, timeout=20)
        if r.status_code == 200:
            log(f"EVENT SENT     {ip} | {username}:{password} | attempt {count}/{MAX_ATTEMPTS} | {country}")
        else:
            log(f"API ERROR      [{r.status_code}] {r.text}")
    except Exception as e:
        log(f"SEND FAILED    {e}")

    if just_blocked:
        log(f"IP BLOCKED     {ip} — {BLOCK_SECONDS}s cooldown")

# -------- SMTP SESSION --------
def handle_session(sock, ip):
    username = password = mail_from = rcpt_to = ""
    body = []
    auth_stage = None
    sent = False

    def send(msg):
        try:
            sock.send((msg + "\r\n").encode())
        except:
            pass

    def finalize():
        nonlocal sent
        if not sent and (username or password or mail_from or rcpt_to or body):
            send_event(ip, username, password, mail_from, rcpt_to, body)
            sent = True

    try:
        send("220 mail.infosat.ma ESMTP Postfix")

        while True:
            try:
                data = sock.recv(1024).decode(errors="ignore").strip()
            except:
                break
            if not data:
                break

            cmd = data.upper()

            if cmd.startswith(("EHLO", "HELO")):
                log(f"  EHLO         {ip} — client: {data.split()[-1]}")
                send(f"250-mail.infosat.ma Hello {data.split()[-1]}")
                send("250-SIZE 52428800")
                send("250-AUTH LOGIN PLAIN")
                send("250-STARTTLS")
                send("250 OK")

            elif cmd.startswith("AUTH LOGIN"):
                log(f"  AUTH START   {ip} — requesting credentials")
                auth_stage = "username"
                send("334 VXNlcm5hbWU6")

            elif cmd.startswith("STARTTLS"):
                log(f"  STARTTLS     {ip} — TLS negotiation requested")
                send("220 Ready to start TLS")

            elif cmd.startswith("MAIL FROM"):
                mail_from = data[10:].strip().strip("<>")
                log(f"  MAIL FROM    {ip} — {mail_from}")
                send("250 OK")

            elif cmd.startswith("RCPT TO"):
                rcpt_to = data[8:].strip().strip("<>")
                log(f"  RCPT TO      {ip} — {rcpt_to}")
                send("250 OK")

            elif cmd.startswith("DATA"):
                log(f"  DATA START   {ip} — receiving message body")
                send("354 End data with <CR><LF>.<CR><LF>")
                data_buffer = ""
                while True:
                    try:
                        chunk = sock.recv(1024).decode(errors="ignore")
                        if not chunk:
                            break
                        data_buffer += chunk
                        if "\r\n.\r\n" in data_buffer:
                            break
                    except:
                        break
                # Sépare le buffer en lignes, retire le terminateur final
                lines = data_buffer.split("\r\n")
                for l in lines:
                    if l.strip() and l.strip() != ".":
                        body.append(l.strip())
                preview = " ".join(body)[:80]
                log(f"  DATA END     {ip} — {len(body)} lines | preview: {preview}")
                send("250 OK: queued")

            elif cmd.startswith("QUIT"):
                log(f"  QUIT         {ip} — session closed by client")
                send("221 Bye")
                finalize()
                break

            elif auth_stage == "username":
                try:
                    username = base64.b64decode(data).decode(errors="ignore").strip()
                except:
                    username = data
                log(f"  USERNAME     {ip} — {username}")
                auth_stage = "password"
                send("334 UGFzc3dvcmQ6")

            elif auth_stage == "password":
                try:
                    password = base64.b64decode(data).decode(errors="ignore").strip()
                except:
                    password = data
                log(f"  PASSWORD     {ip} — {password}")
                auth_stage = None
                send("535 5.7.8 Authentication credentials invalid")

    except Exception as e:
        log(f"SESSION ERROR  {ip} | {e}")
    finally:
        finalize()
        sock.close()

# -------- CONNECTION HANDLER --------
def handle_connection(sock, addr):
    ip = addr[0]
    blocked, remaining = is_ip_blocked(ip)
    if blocked:
        log(f"CONN REJECTED  {ip} — blocked, {remaining}s remaining")
        sock.close()
        return

    log(f"CONNECTION     {ip}:{addr[1]}")
    t = threading.Thread(target=handle_session, args=(sock, ip), daemon=True)
    t.start()

# -------- MAIN --------
def main():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", PORT))
    server.listen(100)

    threading.Thread(target=heartbeat_loop, daemon=True).start()

    print("")
    print("  Cerberus SMTP Honeypot")
    print("  " + "─" * 46)
    print(f"  Sensor      : {SENSOR_ID} — {SENSOR_LOCATION}")
    print(f"  Port        : {PORT}")
    print(f"  Max attempts: {MAX_ATTEMPTS} per {WINDOW_SECONDS}s window")
    print(f"  API target  : {API_URL}")
    print("  " + "─" * 46)
    print("")
    log("READY          Listening for SMTP connections...")
    print("")

    try:
        while True:
            sock, addr = server.accept()
            handle_connection(sock, addr)
    except KeyboardInterrupt:
        print("")
        log("SHUTDOWN       Honeypot stopping...")
    finally:
        server.close()

if __name__ == "__main__":
    main()
