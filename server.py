#!/usr/bin/env python3
"""
OpenClaw Scanner - Backend Server
==================================
Flask API server that wraps nmap to scan LAN for exposed OpenClaw instances.
"""

import json
import os
import re
import socket
import subprocess
import threading
import time
import uuid
from datetime import datetime
from typing import Optional

from flask import Flask, jsonify, request, send_from_directory, render_template

app = Flask(__name__, static_folder="static", template_folder="templates")

# ─── OpenClaw Port Definitions ──────────────────────────────────
OPENCLAW_PORTS = {
    18789: {"name": "Gateway API",       "risk": "high",   "desc": "主要 WebSocket 网关，可远程控制 agent"},
    18791: {"name": "Dashboard/控制面板", "risk": "high",   "desc": "浏览器控制 UI，可查看/操作 agent"},
    17892: {"name": "浏览器中继",         "risk": "medium", "desc": "Chrome 扩展中继服务，可被恶意网站利用"},
    9090:  {"name": "Docker Service",    "risk": "medium", "desc": "Docker 部署的服务端口"},
}

# ─── In-memory scan job store ───────────────────────────────────
scan_jobs = {}  # job_id -> { status, progress, devices, logs, ... }


# ─── Utility ────────────────────────────────────────────────────
def detect_subnet() -> Optional[str]:
    """Auto-detect the local subnet."""
    try:
        if os.uname().sysname == "Darwin":
            result = subprocess.run(["ifconfig"], capture_output=True, text=True, timeout=5)
            for line in result.stdout.split("\n"):
                if "inet " in line and "127.0.0.1" not in line:
                    match = re.search(r"inet (\d+\.\d+\.\d+\.\d+)", line)
                    if match:
                        base = ".".join(match.group(1).split(".")[:3])
                        return f"{base}.0/24"
        else:
            result = subprocess.run(["ip", "-4", "addr", "show"], capture_output=True, text=True, timeout=5)
            for line in result.stdout.split("\n"):
                if "inet " in line and "127.0.0.1" not in line:
                    match = re.search(r"inet (\d+\.\d+\.\d+)/(\d+)", line)
                    if match:
                        return f"{match.group(1)}.0/{match.group(2)}"
    except Exception:
        pass
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ".".join(ip.split(".")[:3]) + ".0/24"
    except Exception:
        return None


def resolve_hostname(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return "-"


def try_identify_openclaw(ip: str, port: int, timeout: float = 2.0) -> Optional[str]:
    """Connect to port and check for OpenClaw signatures."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((ip, port))
        s.send(b"GET / HTTP/1.0\r\nHost: check\r\n\r\n")
        resp = s.recv(1024).decode("utf-8", errors="ignore")
        s.close()
        for sig in ["openclaw", "clawdbot", "moltbot", "vite", "gateway"]:
            if sig in resp.lower():
                return sig
        return None
    except Exception:
        return None


def parse_nmap_xml(xml_output: str, ports: list, skip_dns: bool) -> list:
    """Parse nmap XML output into device list."""
    devices = []
    host_blocks = re.findall(r"<host\s.*?</host>", xml_output, re.DOTALL)

    for block in host_blocks:
        if 'state="up"' not in block:
            continue
        ip_match = re.search(r'<address addr="(\d+\.\d+\.\d+\.\d+)" addrtype="ipv4"', block)
        if not ip_match:
            continue
        ip = ip_match.group(1)

        hostname_match = re.search(r'<hostname name="([^"]+)"', block)
        hostname = hostname_match.group(1) if hostname_match else "-"
        if hostname == "-" and not skip_dns:
            hostname = resolve_hostname(ip)

        open_ports = []
        port_matches = re.findall(
            r'<port protocol="tcp" portid="(\d+)".*?<state state="open"', block, re.DOTALL
        )
        for pm in port_matches:
            pn = int(pm)
            if pn in ports:
                open_ports.append(pn)

        if open_ports:
            risk = "low"
            for p in open_ports:
                if p in OPENCLAW_PORTS:
                    pr = OPENCLAW_PORTS[p]["risk"]
                    if pr == "high":
                        risk = "high"
                    elif pr == "medium" and risk != "high":
                        risk = "medium"

            devices.append({
                "ip": ip,
                "hostname": hostname,
                "open_ports": open_ports,
                "risk": risk,
                "port_details": [
                    {
                        "port": p,
                        "name": OPENCLAW_PORTS.get(p, {}).get("name", "Unknown"),
                        "risk": OPENCLAW_PORTS.get(p, {}).get("risk", "low"),
                        "desc": OPENCLAW_PORTS.get(p, {}).get("desc", ""),
                    }
                    for p in open_ports
                ],
                "confirmed_openclaw": False,
                "signature": None,
            })
    return devices


# ─── Scan Worker ────────────────────────────────────────────────
def run_scan(job_id: str, subnet: str, ports: list, fast: bool, deep: bool):
    """Background scan worker."""
    job = scan_jobs[job_id]

    def add_log(msg, level="info"):
        job["logs"].append({
            "msg": msg, "level": level,
            "ts": datetime.now().strftime("%H:%M:%S"),
        })

    try:
        job["status"] = "discovering"
        add_log(f"开始扫描子网 {subnet}", "system")
        add_log(f"检测端口: {', '.join(str(p) for p in ports)}", "info")

        port_str = ",".join(str(p) for p in ports)
        cmd = ["nmap", "-p", port_str, "--open", "-T4", "-oX", "-", "--noninteractive"]
        if fast:
            cmd += ["-n", "--min-rate=500"]
        cmd.append(subnet)

        add_log(f"执行: {' '.join(cmd)}", "system")

        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)

        if proc.returncode not in (0, 1):
            if "root" in proc.stderr.lower() or "permission" in proc.stderr.lower():
                add_log("nmap 需要 root 权限，请用 sudo 运行本服务", "danger")
            else:
                add_log(f"nmap 错误: {proc.stderr.strip()[:200]}", "danger")
            job["status"] = "error"
            return

        job["status"] = "scanning"
        add_log("nmap 扫描完成，正在解析结果...", "info")

        devices = parse_nmap_xml(proc.stdout, ports, fast)

        # Deep scan
        if deep and devices:
            job["status"] = "probing"
            add_log("正在对暴露端口进行服务指纹识别...", "info")
            for dev in devices:
                for p in dev["open_ports"]:
                    sig = try_identify_openclaw(dev["ip"], p)
                    if sig:
                        dev["confirmed_openclaw"] = True
                        dev["signature"] = sig
                        add_log(f"{dev['ip']}:{p} 确认为 OpenClaw (特征: {sig})", "danger")

        job["devices"] = devices
        job["progress"] = 100

        if devices:
            add_log(f"检测完成！发现 {len(devices)} 台设备暴露了 OpenClaw 端口", "danger")
        else:
            add_log("检测完成，未发现暴露的 OpenClaw 实例", "ok")

        job["status"] = "done"
        job["finished_at"] = datetime.now().isoformat()

    except subprocess.TimeoutExpired:
        add_log("扫描超时 (5分钟)", "danger")
        job["status"] = "error"
    except Exception as e:
        add_log(f"扫描异常: {str(e)}", "danger")
        job["status"] = "error"


# ─── API Routes ─────────────────────────────────────────────────
@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/info", methods=["GET"])
def api_info():
    """Return system info and detected subnet."""
    nmap_ok = False
    nmap_version = None
    try:
        r = subprocess.run(["nmap", "--version"], capture_output=True, text=True, timeout=5)
        nmap_ok = True
        nmap_version = r.stdout.strip().split("\n")[0] if r.stdout else "unknown"
    except Exception:
        pass

    return jsonify({
        "nmap_installed": nmap_ok,
        "nmap_version": nmap_version,
        "detected_subnet": detect_subnet(),
        "ports": OPENCLAW_PORTS,
    })


@app.route("/api/scan", methods=["POST"])
def api_scan():
    """Start a new scan job."""
    data = request.get_json() or {}
    subnet = data.get("subnet") or detect_subnet()
    if not subnet:
        return jsonify({"error": "无法检测子网，请手动指定"}), 400

    ports = data.get("ports", list(OPENCLAW_PORTS.keys()))
    fast = data.get("fast", False)
    deep = data.get("deep", False)

    job_id = str(uuid.uuid4())[:8]
    scan_jobs[job_id] = {
        "id": job_id,
        "status": "queued",
        "subnet": subnet,
        "ports": ports,
        "fast": fast,
        "deep": deep,
        "progress": 0,
        "devices": [],
        "logs": [],
        "started_at": datetime.now().isoformat(),
        "finished_at": None,
    }

    thread = threading.Thread(target=run_scan, args=(job_id, subnet, ports, fast, deep), daemon=True)
    thread.start()

    return jsonify({"job_id": job_id, "status": "queued"})


@app.route("/api/scan/<job_id>", methods=["GET"])
def api_scan_status(job_id):
    """Poll scan job status."""
    job = scan_jobs.get(job_id)
    if not job:
        return jsonify({"error": "任务不存在"}), 404
    return jsonify(job)


@app.route("/api/scan/<job_id>/export", methods=["GET"])
def api_export(job_id):
    """Export scan results as JSON."""
    job = scan_jobs.get(job_id)
    if not job:
        return jsonify({"error": "任务不存在"}), 404
    report = {
        "scan_time": job["started_at"],
        "subnet": job["subnet"],
        "total_exposed": len(job["devices"]),
        "high_risk": len([d for d in job["devices"] if d["risk"] == "high"]),
        "medium_risk": len([d for d in job["devices"] if d["risk"] == "medium"]),
        "devices": job["devices"],
    }
    return jsonify(report)


# ─── Main ───────────────────────────────────────────────────────
if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="OpenClaw Scanner Server")
    parser.add_argument("--host", default="127.0.0.1", help="绑定地址 (默认 127.0.0.1)")
    parser.add_argument("--port", type=int, default=5000, help="端口 (默认 5000)")
    parser.add_argument("--debug", action="store_true", help="调试模式")
    args = parser.parse_args()

    print(f"\n  🦞 OpenClaw Scanner Server")
    print(f"  → http://{args.host}:{args.port}\n")
    app.run(host=args.host, port=args.port, debug=args.debug)
