# 🦞 OpenClaw 局域网暴露检测器

> 扫描公司局域网，检测员工设备上是否有暴露的 OpenClaw 实例，防止安全风险。

---

## 为什么需要这个工具？

[OpenClaw](https://github.com/openclaw/openclaw) 是一款流行的个人 AI 助手，越来越多的员工在工作电脑上部署。但如果配置不当，它的端口会暴露在网络上，攻击者可以：

- **远程控制 AI Agent** — 通过 Gateway API (端口 18789) 执行任意命令
- **窃取 API 密钥** — 读取 OpenAI / Claude 等服务的密钥
- **访问控制面板** — 通过 Dashboard (端口 18791) 查看所有对话和文件
- **利用浏览器中继** — 通过端口 17892 窃取浏览器 Cookie 和会话

本工具可以帮你快速排查公司网络中的暴露实例。

---

## 检测端口

| 端口  | 服务名称           | 风险等级 | 说明                                      |
|------:|--------------------|----------|-------------------------------------------|
| 18789 | Gateway API        | 🔴 高危  | WebSocket 网关，可远程控制 agent           |
| 18791 | Dashboard/控制面板 | 🔴 高危  | 浏览器控制 UI，可查看/操作 agent           |
| 17892 | 浏览器中继         | 🟡 中危  | Chrome 扩展中继服务，可被恶意网站利用      |
| 9090  | Docker Service     | 🟡 中危  | Docker 部署的服务端口                      |

---

## 项目结构

```
openclaw-scanner/
├── server.py          # Flask 后端 API 服务
├── scanner_cli.py     # 独立 CLI 命令行工具
├── templates/
│   └── index.html     # Web 前端仪表盘
├── requirements.txt   # Python 依赖
├── Dockerfile         # Docker 镜像构建
├── docker-compose.yml # Docker Compose 部署
└── README.md          # 本文件
```

---

## 快速开始

### 前置要求

- **Python 3.10+**
- **nmap** — 网络扫描工具

安装 nmap：

```bash
# Ubuntu / Debian
sudo apt install nmap

# macOS
brew install nmap

# CentOS / RHEL
sudo yum install nmap
```

### 方式一：Web 仪表盘（推荐）

适合需要可视化界面的管理员。

```bash
# 1. 克隆项目
git clone <repo-url> openclaw-scanner
cd openclaw-scanner

# 2. 安装依赖
pip install -r requirements.txt

# 3. 启动服务（建议用 sudo 以获取完整扫描权限）
sudo python server.py

# 4. 打开浏览器访问
# http://127.0.0.1:5000
```

在网页界面中：
1. 输入公司子网（如 `192.168.1.0/24`，会自动检测）
2. 勾选「深度探测」确认服务指纹
3. 点击「开始扫描」
4. 查看实时扫描日志和结果
5. 导出 JSON 报告存档

### 方式二：命令行工具

适合运维人员和脚本集成。

```bash
# 自动检测子网并扫描
sudo python scanner_cli.py

# 指定子网
sudo python scanner_cli.py -s 192.168.1.0/24

# 快速扫描 + 深度探测 + 导出报告
sudo python scanner_cli.py --fast --deep -o report.json

# 导出 CSV
sudo python scanner_cli.py -o report.csv

# 无颜色输出（用于日志）
sudo python scanner_cli.py --no-color >> scan.log
```

CLI 参数：

| 参数              | 说明                                |
|-------------------|-------------------------------------|
| `-s`, `--subnet`  | 目标子网（如 `10.0.0.0/24`）        |
| `-p`, `--ports`   | 自定义端口（逗号分隔）              |
| `-o`, `--output`  | 导出报告（`.csv` 或 `.json`）       |
| `--fast`          | 快速模式（跳过 DNS 解析）           |
| `--deep`          | 深度探测（连接端口确认服务类型）    |
| `-v`, `--verbose` | 详细输出                            |
| `--no-color`      | 禁用颜色（适合重定向到文件）        |

### 方式三：Docker 部署

```bash
# 使用 docker-compose（推荐）
sudo docker compose up -d

# 或手动构建运行
sudo docker build -t openclaw-scanner .
sudo docker run --network host openclaw-scanner
```

> ⚠️ 必须使用 `--network host` 模式，否则容器无法扫描宿主机所在的局域网。

---

## API 接口

Web 服务提供以下 REST API，可供自定义集成：

### `GET /api/info`

返回系统信息和检测到的子网。

```json
{
  "nmap_installed": true,
  "nmap_version": "Nmap 7.94SVN",
  "detected_subnet": "192.168.1.0/24",
  "ports": { ... }
}
```

### `POST /api/scan`

启动扫描任务。

```bash
curl -X POST http://127.0.0.1:5000/api/scan \
  -H "Content-Type: application/json" \
  -d '{"subnet": "192.168.1.0/24", "fast": false, "deep": true}'
```

返回：
```json
{ "job_id": "a1b2c3d4", "status": "queued" }
```

### `GET /api/scan/{job_id}`

轮询扫描状态和结果。

### `GET /api/scan/{job_id}/export`

导出扫描报告 JSON。

---

## 定时扫描

建议设置 cron 定期扫描（如每天早上 9 点）：

```bash
# 编辑 crontab
sudo crontab -e

# 添加定时任务（每天 09:00 扫描并保存报告）
0 9 * * * /usr/bin/python3 /path/to/scanner_cli.py --fast -o /var/log/openclaw-scan-$(date +\%F).json --no-color >> /var/log/openclaw-scanner.log 2>&1
```

---

## 发现暴露后怎么办？

1. **立即通知员工** — 告知他们的 OpenClaw 端口暴露在网络上
2. **封锁端口** — 在设备防火墙中禁止入站连接：
   ```bash
   sudo ufw deny 18789
   sudo ufw deny 18791
   sudo ufw deny 17892
   sudo ufw deny 9090
   ```
3. **改用安全访问方式** — SSH 隧道或 Tailscale：
   ```bash
   # SSH 隧道
   ssh -L 18789:localhost:18789 user@remote-host

   # 或安装 Tailscale
   curl -fsSL https://tailscale.com/install.sh | sh
   tailscale up
   ```
4. **轮换所有密钥** — 假设已暴露的 API 密钥（OpenAI、Claude 等）已被泄露
5. **制定公司政策** — 明确规定 AI 助手的使用规范和安全要求

---

## 安全提示

- ⚠️ **仅在你有权管理的网络上使用此工具**
- 本工具仅扫描指定端口是否开放，不会对目标设备造成任何修改
- 建议使用 `sudo` 运行以获得 nmap 的完整扫描能力
- Web 服务默认只绑定 `127.0.0.1`，如需远程访问请注意安全配置

---

## 许可证

MIT License
