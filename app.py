

from flask import Flask, render_template, request, redirect, url_for
import psutil
import socket
from datetime import datetime
from collections import Counter

import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

app = Flask(
    __name__,
    template_folder=os.path.join(BASE_DIR, "templates")
)

# Firewall rules (simulation mode)
blocked_ips = set()
allowed_ips = set()
activity_logs = []

def add_log(message):
    activity_logs.insert(0, {
        "message": message,
        "time": datetime.now().strftime("%H:%M:%S")
    })
    del activity_logs[50:]

def get_network_stats():
    stats = psutil.net_io_counters()

    return {
        "sent": round(stats.bytes_sent / (1024 * 1024), 2),
        "received": round(stats.bytes_recv / (1024 * 1024), 2)
    }

def get_network_connections():
    connections = []

    try:
        for conn in psutil.net_connections(kind="inet"):
            if not conn.raddr:
                continue

            remote_ip = conn.raddr.ip
            status = "BLOCKED" if remote_ip in blocked_ips else "MONITORED"

            connections.append({
                "ip": remote_ip,
                "port": conn.raddr.port,
                "protocol": "TCP" if conn.type == socket.SOCK_STREAM else "UDP",
                "status": status
            })

    except (psutil.AccessDenied, OSError):
        pass

    return connections[:30]

@app.route("/")
def dashboard():
    stats = get_network_stats()
    connections = get_network_connections()

    protocols = Counter(
        item["protocol"] for item in connections
    )

    return render_template(
        "index.html",
        stats=stats,
        connections=connections,
        blocked_ips=blocked_ips,
        allowed_ips=allowed_ips,
        logs=activity_logs,
        total_connections=len(connections),
        tcp_count=protocols.get("TCP", 0),
        udp_count=protocols.get("UDP", 0)
    )

@app.route("/add_rule", methods=["POST"])
def add_rule():
    ip = request.form.get("ip", "").strip()
    action = request.form.get("action", "")

    try:
        socket.inet_aton(ip)

        if action == "block":
            blocked_ips.add(ip)
            allowed_ips.discard(ip)
            add_log(f"IP {ip} added to simulated blocklist")

        elif action == "allow":
            allowed_ips.add(ip)
            blocked_ips.discard(ip)
            add_log(f"IP {ip} added to allowlist")

    except OSError:
        add_log("Invalid IPv4 address rejected")

    return redirect(url_for("dashboard"))

@app.route("/remove_rule", methods=["POST"])
def remove_rule():
    ip = request.form.get("ip", "").strip()

    blocked_ips.discard(ip)
    allowed_ips.discard(ip)

    add_log(f"Firewall rule removed for {ip}")

    return redirect(url_for("dashboard"))

@app.route("/clear_logs", methods=["POST"])
def clear_logs():
    activity_logs.clear()
    return redirect(url_for("dashboard"))

if __name__ == "__main__":
    add_log("SENTINEL FIREWALL monitoring dashboard started")
    app.run(debug=True)
