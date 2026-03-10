#!/usr/bin/env python3
"""
OpenClaw Scanner - CLI 版本
============================
独立的命令行扫描工具，无需启动 Web 服务。

用法:
  sudo python scanner_cli.py
  sudo python scanner_cli.py -s 192.168.1.0/24
  sudo python scanner_cli.py --fast -o report.csv
  sudo python scanner_cli.py --deep -o report.json
"""

import argparse
import csv
import json
import os
import re
import socket
import subprocess
import sys
import time
from datetime import datetime
from typing import Optional


# ─── ANSI Colors ────────────────────────────────────────────────
class C:
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    BLUE    = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN    = "\033[96m"
    BOLD    = "\033[1m"
    DIM     = "\033[2m"
    RESET   = "\033[0m"

    @staticmethod
    def disable():
        for attr in ["RED", "GREEN", "YELLOW", "BLUE", "MAGENTA", "CYAN", "BOLD", "DIM", "RESET"]:
            setattr(C, attr, "")


# ─── Port Definitions ──────────────────────────────────────────
OPENCLAW_PORTS = {
    18789: ("Gateway API",       "high",   "主要 WebSocket 网关，可远程控制 agent"),
    18791: ("Dashboard/控制面板", "high",   "浏览器控制 UI，可查看/操作 agent"),
    17892: ("浏览器中继",         "medium", "Chrome 扩展中继服务，可被恶意网站利用"),
    9090:  ("Docker Service",    "medium", "Docker 部署的服务端口"),
}

RISK_COLORS = {"high": C.RED, "medium": C.YELLOW, "low": C.GREEN}


def banner():
    print(f"""
{C.RED}{C.BOLD}  ╔══════════════════════════════════════════════════╗
  ║        🦞 OpenClaw 局域网暴露检测器              ║
  ║        LAN Exposure Scanner v1.0   (CLI)         ║
  ╚══════════════════════════════════════════════════╝{C.RESET}
""")


def log(msg: str, level: str = "info"):
    ts = datetime.now().strftime("%H:%M:%S")
    prefix_map = {
        "info":   f"{C.BLUE}[信息]{C.RESET}",
        "ok":     f"{C.GREEN}[安全]{C.RESET}",
        "warn":   f"{C.YELLOW}[警告]{C.RESET}",
        "danger": f"{C.RED}[危险]{C.RESET}",
        "system": f"{C.MAGENTA}[系统]{C.RESET}",
    }
    print(f"  {C.DIM}{ts}{C.RESET}  {prefix_map.get(level, prefix_map['info'])}  {msg}")


def check_nmap() -> bool:
    try:
        r = subprocess.run(["nmap", "--version"], capture_output=True, text=True, timeout=10)
        ver = r.stdout.strip().split("\n")[0] if r.stdout else "unknown"
        log(f"检测到 nmap: {ver}", "system")
        return True
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False


def detect_subnet() -> Optional[str]:
    try:
        if sys.platform == "darwin":
            r = subprocess.run(["ifconfig"], capture_output=True, text=True, timeout=5)
            for line in r.stdout.split("\n"):
                if "inet " in line and "127.0.0.1" not in line:
                    m = re.search(r"inet (\d+\.\d+\.\d+\.\d+)", line)
                    if m:
                        return ".".join(m.group(1).split(".")[:3]) + ".0/24"
        else:
            r = subprocess.run(["ip", "-4", "addr", "show"], capture_output=True, text=True, timeout=5)
            for line in r.stdout.split("\n"):
                if "inet " in line and "127.0.0.1" not in line:
                    m = re.search(r"inet (\d+\.\d+\.\d+)/(\d+)", line)
                    if m:
                        return f"{m.group(1)}.0/{m.group(2)}"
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


def scan_with_nmap(subnet: str, ports: list, fast: bool = False, verbose: bool = False) -> list:
    port_str = ",".join(str(p) for p in ports)
    cmd = ["nmap", "-p", port_str, "--open", "-T4", "-oX", "-", "--noninteractive"]
    if fast:
        cmd += ["-n", "--min-rate=500"]
    cmd.append(subnet)

    log(f"执行: {' '.join(cmd)}", "system")
    print()

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    except subprocess.TimeoutExpired:
        log("扫描超时 (5分钟)，请缩小子网范围或使用 --fast", "warn")
        return []

    if proc.returncode not in (0, 1):
        if "root" in proc.stderr.lower() or "permission" in proc.stderr.lower():
            log("nmap 需要 root 权限: sudo python scanner_cli.py", "danger")
        else:
            log(f"nmap 错误: {proc.stderr.strip()[:200]}", "danger")
        return []

    devices = []
    host_blocks = re.findall(r"<host\s.*?</host>", proc.stdout, re.DOTALL)

    for block in host_blocks:
        if 'state="up"' not in block:
            continue
        ip_match = re.search(r'<address addr="(\d+\.\d+\.\d+\.\d+)" addrtype="ipv4"', block)
        if not ip_match:
            continue
        ip = ip_match.group(1)

        hn_match = re.search(r'<hostname name="([^"]+)"', block)
        hostname = hn_match.group(1) if hn_match else "-"
        if hostname == "-" and not fast:
            hostname = resolve_hostname(ip)

        open_ports = []
        for pm in re.findall(r'<port protocol="tcp" portid="(\d+)".*?<state state="open"', block, re.DOTALL):
            pn = int(pm)
            if pn in ports:
                open_ports.append(pn)

        if open_ports:
            risk = "low"
            for p in open_ports:
                if p in OPENCLAW_PORTS:
                    pr = OPENCLAW_PORTS[p][1]
                    if pr == "high":
                        risk = "high"
                    elif pr == "medium" and risk != "high":
                        risk = "medium"
            devices.append({
                "ip": ip, "hostname": hostname,
                "open_ports": open_ports, "risk": risk,
                "scan_time": datetime.now().isoformat(),
            })

    return devices


def print_results(devices: list, scan_time: float, subnet: str):
    print()
    print(f"  {C.BOLD}{'─' * 60}{C.RESET}")
    print(f"  {C.BOLD}扫描报告{C.RESET}    子网: {subnet}    耗时: {scan_time:.1f}s")
    print(f"  {C.BOLD}{'─' * 60}{C.RESET}")

    if not devices:
        print(f"\n  {C.GREEN}{C.BOLD}  ✅ 未检测到暴露的 OpenClaw 实例{C.RESET}")
        print(f"  {C.DIM}  所有设备的 OpenClaw 相关端口均已关闭。{C.RESET}\n")
        return

    risk_order = {"high": 0, "medium": 1, "low": 2}
    devices.sort(key=lambda d: (risk_order.get(d["risk"], 9), d["ip"]))

    print(f"\n  {C.RED}{C.BOLD}  ⚠  发现 {len(devices)} 台设备暴露了 OpenClaw 端口{C.RESET}\n")

    header = f"  {'IP 地址':<18} {'主机名':<28} {'暴露端口':<32} {'风险':<6}"
    print(f"  {C.DIM}{'─' * 86}{C.RESET}")
    print(f"{C.BOLD}{header}{C.RESET}")
    print(f"  {C.DIM}{'─' * 86}{C.RESET}")

    for dev in devices:
        rc = RISK_COLORS.get(dev["risk"], C.RESET)
        rl = {"high": "高危", "medium": "中危", "low": "低危"}.get(dev["risk"], "未知")
        ps = ", ".join(f"{p}({OPENCLAW_PORTS.get(p, ('未知','low',''))[0]})" for p in dev["open_ports"])
        hn = dev["hostname"][:26] + ".." if len(dev["hostname"]) > 28 else dev["hostname"]
        print(f"  {C.RED}{dev['ip']:<18}{C.RESET} {hn:<28} {ps:<32} {rc}{C.BOLD}{rl}{C.RESET}")

    print(f"  {C.DIM}{'─' * 86}{C.RESET}")
    print(f"""
  {C.YELLOW}{C.BOLD}建议措施:{C.RESET}
  {C.DIM}1.{C.RESET} 通知相关员工立即关闭公网暴露端口
  {C.DIM}2.{C.RESET} 使用防火墙封锁入站流量:  {C.CYAN}sudo ufw deny 18789{C.RESET}
  {C.DIM}3.{C.RESET} 改用 SSH 隧道访问:       {C.CYAN}ssh -L 18789:localhost:18789 user@host{C.RESET}
  {C.DIM}4.{C.RESET} 部署 Tailscale/VPN 替代直接暴露
  {C.DIM}5.{C.RESET} 所有暴露实例的 API 密钥应{C.RED}立即轮换{C.RESET}
""")


def export_csv(devices, filepath):
    with open(filepath, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(["IP地址", "主机名", "暴露端口", "端口说明", "风险等级", "扫描时间"])
        for dev in devices:
            for p in dev["open_ports"]:
                label = OPENCLAW_PORTS.get(p, ("未知", "low", ""))[0]
                w.writerow([dev["ip"], dev["hostname"], p, label, dev["risk"], dev["scan_time"]])
    log(f"CSV 报告已保存: {filepath}", "ok")


def export_json(devices, filepath):
    report = {
        "scan_time": datetime.now().isoformat(),
        "total_exposed": len(devices),
        "high_risk": len([d for d in devices if d["risk"] == "high"]),
        "medium_risk": len([d for d in devices if d["risk"] == "medium"]),
        "devices": devices,
    }
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    log(f"JSON 报告已保存: {filepath}", "ok")


def main():
    parser = argparse.ArgumentParser(
        description="🦞 OpenClaw 局域网暴露检测器 (CLI)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  sudo python scanner_cli.py                      # 自动检测子网
  sudo python scanner_cli.py -s 10.0.0.0/24       # 指定子网
  sudo python scanner_cli.py -o report.csv         # 导出 CSV
  sudo python scanner_cli.py --fast --deep         # 快速扫描 + 深度探测
""",
    )
    parser.add_argument("-s", "--subnet", help="目标子网 (如 192.168.1.0/24)")
    parser.add_argument("-p", "--ports", help=f"扫描端口 (默认: {','.join(str(p) for p in OPENCLAW_PORTS)})")
    parser.add_argument("-o", "--output", help="导出报告 (.csv 或 .json)")
    parser.add_argument("--fast", action="store_true", help="快速扫描")
    parser.add_argument("--deep", action="store_true", help="深度探测服务指纹")
    parser.add_argument("-v", "--verbose", action="store_true", help="详细输出")
    parser.add_argument("--no-color", action="store_true", help="禁用颜色")
    args = parser.parse_args()

    if args.no_color:
        C.disable()

    banner()

    if not check_nmap():
        log("未找到 nmap，请先安装:", "danger")
        print(f"    Ubuntu/Debian:  {C.CYAN}sudo apt install nmap{C.RESET}")
        print(f"    macOS:          {C.CYAN}brew install nmap{C.RESET}")
        sys.exit(1)

    subnet = args.subnet or detect_subnet()
    if not subnet:
        log("无法自动检测子网，请使用 -s 指定", "danger")
        sys.exit(1)
    log(f"目标子网: {subnet}", "ok" if args.subnet else "info")

    ports = [int(p) for p in args.ports.split(",")] if args.ports else list(OPENCLAW_PORTS.keys())
    log(f"检测端口: {', '.join(str(p) for p in ports)}", "info")
    print()

    start = time.time()
    devices = scan_with_nmap(subnet, ports, fast=args.fast, verbose=args.verbose)
    elapsed = time.time() - start

    if args.deep and devices:
        log("正在进行服务指纹识别...", "info")
        for dev in devices:
            for p in dev["open_ports"]:
                sig = try_identify_openclaw(dev["ip"], p)
                if sig:
                    log(f"  {dev['ip']}:{p} 确认为 OpenClaw (特征: {sig})", "danger")

    print_results(devices, elapsed, subnet)

    if args.output:
        if args.output.endswith(".json"):
            export_json(devices, args.output)
        else:
            export_csv(devices, args.output)

    sys.exit(1 if devices else 0)


if __name__ == "__main__":
    main()
