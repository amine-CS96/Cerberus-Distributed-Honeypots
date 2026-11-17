from flask import Flask, request, render_template_string
import requests
import uuid
from datetime import datetime, timezone
import logging
import time
import signal
import sys
import threading
from collections import defaultdict

attempt_lock = threading.Lock()
# -------- CONFIG --------
API_URL = "http://localhost:8000/api/v1/ingest"
HEALTH_URL = "http://localhost:8000/health"

SENSOR_ID = "http-low-ma-1"
SENSOR_LOCATION = "Agadir"
PORT = 8080

MAX_ATTEMPTS = 10
WINDOW_SECONDS = 120
BLOCK_SECONDS = 120

ip_attempts = defaultdict(list)
blocked_ips = {}

# -------- LOGGING --------
werkzeug_log = logging.getLogger('werkzeug')
werkzeug_log.setLevel(logging.ERROR)

app = Flask(__name__)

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
    """
    Fusionne l'ancien is_ip_blocked() + register_attempt() en une seule
    section critique. Élimine la fenêtre de course qui permettait à des
    requêtes concurrentes (Hydra multi-thread) de passer entre la
    vérification du blocage et l'enregistrement de la tentative.
    """
    with attempt_lock:
        now = time.time()

        if ip in blocked_ips:
            unblock_at = blocked_ips[ip]
            if now < unblock_at:
                return "blocked", int(unblock_at - now)
            del blocked_ips[ip]

        ip_attempts[ip] = [t for t in ip_attempts[ip] if now - t <= WINDOW_SECONDS]
        ip_attempts[ip].append(now)
        count = len(ip_attempts[ip])

        if count >= MAX_ATTEMPTS:
            blocked_ips[ip] = now + BLOCK_SECONDS
            ip_attempts[ip] = []
            return "just_blocked", count

        return "ok", count

def is_currently_blocked(ip):
    with attempt_lock:
        if ip in blocked_ips:
            remaining = blocked_ips[ip] - time.time()
            if remaining > 0:
                return True, int(remaining)
            del blocked_ips[ip]
        return False, 0

def heartbeat_loop():
    while True:
        try:
            requests.post("http://localhost:8000/api/v1/heartbeat",
                           json={"sensor_id": SENSOR_ID}, timeout=5)
        except:
            pass
        time.sleep(30)
# -------- HTML --------
LOGIN_HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>INFOSAT | Admin Portal</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet">
<link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.1/css/all.min.css">
<style>
* { margin: 0; padding: 0; box-sizing: border-box; font-family: 'Inter', sans-serif; }

body {
    background: #060d16;
    background-image:
        radial-gradient(circle at 15% 15%, rgba(0, 145, 213, 0.16) 0%, transparent 45%),
        radial-gradient(circle at 85% 85%, rgba(0, 176, 155, 0.14) 0%, transparent 45%),
        radial-gradient(circle at 85% 15%, rgba(120, 70, 220, 0.08) 0%, transparent 40%);
    min-height: 100vh;
    position: relative;
    display: flex;
    justify-content: center;
    align-items: center;
    padding: 20px;
    overflow: hidden;
}

.grid-overlay {
    position: absolute;
    inset: 0;
    background-image:
        linear-gradient(rgba(255,255,255,0.025) 1px, transparent 1px),
        linear-gradient(90deg, rgba(255,255,255,0.025) 1px, transparent 1px);
    background-size: 48px 48px;
    mask-image: radial-gradient(ellipse 80% 60% at 50% 40%, black 20%, transparent 75%);
}

.wrapper {
    width: 100%;
    max-width: 410px;
    position: relative;
    z-index: 1;
}

.brand {
    text-align: center;
    margin-bottom: 32px;
}

.shield {
    width: 60px;
    height: 60px;
    margin: 0 auto 16px;
    border-radius: 16px;
    background: linear-gradient(135deg, #0091d5, #00b09b);
    display: flex;
    align-items: center;
    justify-content: center;
    font-size: 26px;
    color: white;
    box-shadow: 0 0 0 1px rgba(255,255,255,0.08), 0 12px 32px rgba(0, 145, 213, 0.35), 0 0 40px rgba(0, 176, 155, 0.15);
    position: relative;
}

.shield::after {
    content: '';
    position: absolute;
    inset: -6px;
    border-radius: 20px;
    border: 1px solid rgba(0, 176, 200, 0.25);
    animation: pulse-ring 2.5s ease-out infinite;
}

@keyframes pulse-ring {
    0% { transform: scale(0.92); opacity: 1; }
    100% { transform: scale(1.25); opacity: 0; }
}

.brand-name {
    font-size: 26px;
    font-weight: 700;
    letter-spacing: 1.5px;
    color: #f0f6fa;
}

.brand p {
    color: #5c7891;
    font-size: 13px;
    margin-top: 6px;
    letter-spacing: 0.4px;
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 6px;
}

.brand p i { font-size: 11px; color: #00b09b; }

.box {
    background: rgba(16, 26, 40, 0.7);
    backdrop-filter: blur(20px);
    -webkit-backdrop-filter: blur(20px);
    border: 1px solid rgba(255, 255, 255, 0.07);
    border-radius: 18px;
    padding: 38px 34px;
    box-shadow: 0 25px 60px rgba(0, 0, 0, 0.45), inset 0 1px 0 rgba(255,255,255,0.04);
}

.box h2 {
    color: #f0f6fa;
    font-size: 19px;
    font-weight: 600;
    margin-bottom: 5px;
}

.box .subtitle {
    color: #5c7891;
    font-size: 13.5px;
    margin-bottom: 26px;
}

.error {
    background: rgba(217, 68, 68, 0.1);
    border: 1px solid rgba(217, 68, 68, 0.3);
    color: #ff9494;
    font-size: 13px;
    padding: 11px 14px;
    border-radius: 10px;
    margin-bottom: 20px;
    display: flex;
    align-items: center;
    gap: 9px;
    animation: shake 0.4s ease;
}

@keyframes shake {
    0%, 100% { transform: translateX(0); }
    25% { transform: translateX(-4px); }
    75% { transform: translateX(4px); }
}

.error i { font-size: 14px; }

.field { margin-bottom: 20px; }

.field label {
    display: block;
    color: #8ba3b8;
    font-size: 12px;
    font-weight: 500;
    margin-bottom: 8px;
    letter-spacing: 0.4px;
}

.input-group {
    position: relative;
    display: flex;
    align-items: center;
}

.input-group i {
    position: absolute;
    left: 15px;
    color: #4d6478;
    font-size: 14px;
    transition: color 0.2s;
}

.field input {
    width: 100%;
    padding: 13px 14px 13px 42px;
    background: rgba(255, 255, 255, 0.035);
    border: 1px solid rgba(255, 255, 255, 0.09);
    border-radius: 10px;
    color: #f0f6fa;
    font-size: 14px;
    outline: none;
    transition: border-color 0.2s, background 0.2s, box-shadow 0.2s;
}

.field input::placeholder { color: #45596d; }

.field input:focus {
    border-color: #0091d5;
    background: rgba(255, 255, 255, 0.055);
    box-shadow: 0 0 0 3px rgba(0, 145, 213, 0.12);
}

.field input:focus + i,
.input-group:has(input:focus) i { color: #00b09b; }

button {
    width: 100%;
    padding: 14px;
    margin-top: 6px;
    background: linear-gradient(135deg, #0091d5, #00b09b);
    background-size: 150% 150%;
    border: none;
    border-radius: 10px;
    color: white;
    font-size: 14.5px;
    font-weight: 600;
    letter-spacing: 0.3px;
    cursor: pointer;
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 8px;
    transition: opacity 0.2s, transform 0.1s, box-shadow 0.2s;
    box-shadow: 0 8px 24px rgba(0, 145, 213, 0.3);
}

button:hover {
    opacity: 0.95;
    box-shadow: 0 10px 28px rgba(0, 145, 213, 0.4);
}

button:active { transform: scale(0.98); }

.divider {
    display: flex;
    align-items: center;
    gap: 12px;
    margin: 24px 0 18px;
}

.divider::before, .divider::after {
    content: '';
    flex: 1;
    height: 1px;
    background: rgba(255,255,255,0.06);
}

.divider span {
    color: #45596d;
    font-size: 11px;
    letter-spacing: 0.5px;
}

.security-note {
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 7px;
    color: #4d6478;
    font-size: 11.5px;
}

.security-note i { color: #00b09b; font-size: 11px; }

.footer {
    text-align: center;
    margin-top: 24px;
    color: #33455a;
    font-size: 11px;
    letter-spacing: 0.3px;
}
</style>
</head>
<body>

<div class="grid-overlay"></div>

<div class="wrapper">

<div class="brand">
    <div class="shield"><i class="fa-solid fa-shield-halved"></i></div>
    <div class="brand-name">INFOSAT</div>
    <p><i class="fa-solid fa-circle"></i> Secure administration portal</p>
</div>

<div class="box">
    <h2>Sign in</h2>
    <div class="subtitle">Enter your credentials to access the console</div>

    {% if error %}
    <div class="error"><i class="fa-solid fa-triangle-exclamation"></i> {{ error }}</div>
    {% endif %}

    <form method="POST">
        <div class="field">
            <label>Administrator ID</label>
            <div class="input-group">
                <i class="fa-solid fa-user"></i>
                <input name="username" placeholder="e.g. admin.infosat" required autocomplete="off">
            </div>
        </div>
        <div class="field">
            <label>Password</label>
            <div class="input-group">
                <i class="fa-solid fa-lock"></i>
                <input name="password" type="password" placeholder="••••••••" required autocomplete="off">
            </div>
        </div>
        <button type="submit"><i class="fa-solid fa-arrow-right-to-bracket"></i> Sign in</button>
    </form>

    <div class="divider"><span>PROTECTED ACCESS</span></div>

    <div class="security-note">
        <i class="fa-solid fa-lock"></i> 256-bit encrypted connection
    </div>
</div>

<div class="footer">
    INFOSAT © 2026 — Authorized personnel only
</div>

</div>

</body>
</html>
"""

# -------- ROUTE --------
@app.route("/", methods=["GET", "POST"])
def login():
    source_ip = request.remote_addr

    if request.method == "GET":
        blocked, remaining = is_currently_blocked(source_ip)
        if blocked:
            log(f"REQ REJECTED   {source_ip} — blocked, {remaining}s remaining")
            return render_template_string(
                LOGIN_HTML,
                error=f"Too many attempts. IP blocked for {remaining} seconds."
            ), 403
        return render_template_string(LOGIN_HTML)

    # POST : vérification + enregistrement atomiques (fix de la race condition)
    username = request.form.get("username", "")
    password = request.form.get("password", "")

    status, info = check_and_register(source_ip)

    if status == "blocked":
        log(f"REQ REJECTED   {source_ip} — blocked, {info}s remaining")
        return render_template_string(
            LOGIN_HTML,
            error=f"Too many attempts. IP blocked for {info} seconds."
        ), 403

    just_blocked = (status == "just_blocked")
    count = info
    level = "high" if just_blocked else "low"
    country = get_country(source_ip)

    payload = {
        "event_id": str(uuid.uuid4()),
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sensor_id": SENSOR_ID,
        "sensor_location": SENSOR_LOCATION,
        "source_ip": source_ip,
        "attacker_country": country,
        "vector": "http",
        "interaction_level": level,
        "payload": {
            "username_attempted": username,
            "password_attempted": password,
            "commands_executed": [],
            "files_dropped": []
        }
    }

    try:
        requests.get(HEALTH_URL, timeout=10)
        r = requests.post(API_URL, json=payload, timeout=20)
        if r.status_code == 200:
            log(f"EVENT SENT     {source_ip} | {username}:{password} | attempt {count}/{MAX_ATTEMPTS} | {country}")
        else:
            log(f"API ERROR      [{r.status_code}] {r.text}")
    except Exception as e:
        log(f"SEND FAILED    {e}")

    if just_blocked:
        log(f"IP BLOCKED     {source_ip} — {BLOCK_SECONDS}s cooldown")
        return render_template_string(
            LOGIN_HTML,
            error="Too many attempts. Your IP has been blocked for 2 minutes."
        ), 403

    return render_template_string(LOGIN_HTML, error="Invalid username or password")

# -------- SHUTDOWN --------
def handle_shutdown(signum, frame):
    print("")
    log("SHUTDOWN       Honeypot stopping...")
    sys.exit(0)

signal.signal(signal.SIGINT, handle_shutdown)
signal.signal(signal.SIGTERM, handle_shutdown)

# -------- MAIN --------
if __name__ == "__main__":
    print("")
    print("  Cerberus HTTP Honeypot")
    print("  " + "─" * 46)
    print(f"  Sensor      : {SENSOR_ID} — {SENSOR_LOCATION}")
    print(f"  Port        : {PORT}")
    print(f"  Max attempts: {MAX_ATTEMPTS} per {WINDOW_SECONDS}s window")
    print(f"  API target  : {API_URL}")
    print("  " + "─" * 46)
    print("")
    log("READY          Listening for HTTP connections...")
    print("")
    threading.Thread(target=heartbeat_loop, daemon=True).start()
    app.run(host="0.0.0.0", port=PORT, use_reloader=False)
