# net-monitor — multi-channel LAN watchdog

[![ko-fi](https://ko-fi.com/img/githubbutton_sm.svg)](https://ko-fi.com/chabnco)

Scans your network every 5 minutes and sends an alert whenever a previously unseen device connects.

Uses **nmap via Docker** — no host installation required.  
**6 notification channels supported: Discord, Slack, Telegram, ntfy, Pushover, Gotify** — configure any combination, all active channels receive every alert.

## Alerts

**On first run** (baseline registration):

```
🔍 Net Monitor — Initialised
42 devices registered as baseline.

🍓 192.168.1.89  — Raspberry Pi  raspberrypi
🖧  192.168.1.1   — SFR SAS
📡 192.168.1.12  — TP-LINK ...
🍎 192.168.1.34  — Apple   iphone
...
```

**On new device detected:**

```
🚨 1 new device detected on 192.168.1.0/24

📱 New device
IP:       192.168.1.73
MAC:      DC:A6:32:xx:xx:xx
Vendor:   Raspberry Pi Trading Ltd
Hostname: raspberrypi-new
```

## How it works

1. Runs `docker run --rm --network host instrumentisto/nmap -sn <subnet>` to discover live hosts.
2. Parses the XML output to extract IP, MAC, vendor (from nmap's MAC database) and hostname.
3. On first run: saves all devices as baseline, sends a summary — **no alert**.
4. On subsequent runs: alerts on any MAC address not seen before, then updates the state file.
5. IP changes (DHCP) are tracked silently — alerts are MAC-based.

## Requirements

- Python 3.8+
- Docker on the host (used to run nmap without installing it)
- At least one notification channel configured (see below)
- Root or `sudo` for the cron job (raw socket scanning requires elevated privileges)

## Setup

### 1. Copy the script

```bash
mkdir -p /opt/docker/net-monitor
cp net_monitor.py /opt/docker/net-monitor/
```

### 2. Create an env file

```bash
# /opt/docker/net-monitor/.env

# Network
LAN_SUBNET=192.168.1.0/24
STATE_FILE=/opt/docker/net-monitor/known_devices.json

# Notification channels — set any combination
DISCORD_WEBHOOK=https://discord.com/api/webhooks/YOUR_ID/YOUR_TOKEN
SLACK_WEBHOOK=https://hooks.slack.com/services/YOUR/SLACK/WEBHOOK
TELEGRAM_TOKEN=123456:ABCdef...
TELEGRAM_CHAT_ID=-1001234567890
NTFY_URL=https://ntfy.sh/your-private-topic
PUSHOVER_TOKEN=your_app_token
PUSHOVER_USER=your_user_key
GOTIFY_URL=http://gotify:80
GOTIFY_TOKEN=your_gotify_token
```

### 3. Add to cron (every 5 minutes)

```bash
# /etc/cron.d/net-monitor
*/5 * * * * root set -a; . /opt/docker/net-monitor/.env; set +a; python3 /opt/docker/net-monitor/net_monitor.py >> /var/log/net-monitor.log 2>&1
```

## Notification channels

| Channel | Environment variables | Notes |
|---------|----------------------|-------|
| **Discord** | `DISCORD_WEBHOOK` | Rich embeds with color coding |
| **Slack** | `SLACK_WEBHOOK` | Block Kit layout |
| **Telegram** | `TELEGRAM_TOKEN` + `TELEGRAM_CHAT_ID` | Markdown formatting |
| **ntfy** | `NTFY_URL` | Self-hosted or ntfy.sh; priority: `urgent` for alerts |
| **Pushover** | `PUSHOVER_TOKEN` + `PUSHOVER_USER` | Priority 1 for alerts, 0 for info |
| **Gotify** | `GOTIFY_URL` + `GOTIFY_TOKEN` | Priority 8 for alerts, 4 for info |

All configured channels receive every notification. Errors in one channel don't block others.

### Getting a Telegram chat ID

```bash
# 1. Create a bot via @BotFather → get TELEGRAM_TOKEN
# 2. Send any message to your bot
# 3. Find your chat ID:
curl "https://api.telegram.org/bot<TOKEN>/getUpdates" | python3 -m json.tool | grep '"id"'
```

## Other settings

| Variable | Default | Description |
|----------|---------|-------------|
| `LAN_SUBNET` | `192.168.1.0/24` | Subnet to scan in CIDR notation |
| `STATE_FILE` | `/opt/docker/net-monitor/known_devices.json` | Path to persist known devices |
| `NMAP_IMAGE` | `instrumentisto/nmap:latest` | Docker image used to run nmap |

## Resetting the baseline

To re-register all current devices as the new baseline (no alert on next run):

```bash
rm /opt/docker/net-monitor/known_devices.json
```

The next cron execution will re-initialise and send a summary.

## Vendor emoji

Vendor names from nmap's MAC database are matched to emojis automatically:

| Vendor keyword | Emoji |
|---------------|-------|
| Apple | 🍎 |
| Samsung / Xiaomi | 📱 |
| Raspberry Pi | 🍓 |
| TP-Link | 📡 |
| Espressif / Philips / Tuya | 💡 |
| Google | 🔵 |
| Amazon | 📦 |
| Brother | 🖨️ |
| Other | 🖧 |

Add your own in the `VENDOR_EMOJI` dict at the top of the script.

## Notes

- nmap `-sn` (ping scan) is passive — no port scanning, no intrusion.
- The nmap Docker image is pulled on first run (~15 MB) and cached afterwards.
- Devices that disappear from the network are **not** alerted on — only new arrivals.

## Compatibility

Tested on Debian Bookworm (Raspberry Pi 5). Works on any Linux host running Docker with access to the LAN.

## License

MIT
