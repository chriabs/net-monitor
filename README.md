# net-monitor

LAN new device detector — scans your network every 5 minutes and sends a Discord alert whenever a previously unseen device connects.

Uses **nmap via Docker** — no host installation required.

## Discord alerts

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
- Docker on the host (used to run nmap without host installation)
- A Discord webhook URL
- Root or `sudo` privileges for raw socket scanning (or run the cron job as root)

## Setup

### 1. Copy the script

```bash
mkdir -p /opt/docker/net-monitor
cp net_monitor.py /opt/docker/net-monitor/
```

### 2. Add to cron (every 5 minutes)

```bash
# /etc/cron.d/net-monitor
*/5 * * * * root DISCORD_WEBHOOK=https://discord.com/api/webhooks/... python3 /opt/docker/net-monitor/net_monitor.py >> /var/log/net-monitor.log 2>&1
```

Or with an env file:

```bash
# /opt/docker/net-monitor/.env
DISCORD_WEBHOOK=https://discord.com/api/webhooks/YOUR_ID/YOUR_TOKEN
LAN_SUBNET=192.168.1.0/24
STATE_FILE=/opt/docker/net-monitor/known_devices.json
```

```
*/5 * * * * root set -a; . /opt/docker/net-monitor/.env; set +a; python3 /opt/docker/net-monitor/net_monitor.py >> /var/log/net-monitor.log 2>&1
```

## Environment variables

| Variable | Default | Description |
|----------|---------|-------------|
| `DISCORD_WEBHOOK` | *(required)* | Discord webhook URL |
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
- Devices that disappear from the network are **not** alerted on — only arrivals.

## Compatibility

Tested on Debian Bookworm (Raspberry Pi 5). Works on any Linux host running Docker with access to the LAN.

## License

MIT
