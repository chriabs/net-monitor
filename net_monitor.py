#!/usr/bin/env python3
"""
LAN new device detector — scans the network every 5 minutes via nmap (in Docker,
no host installation needed) and sends a Discord alert when a new device appears.

On first run, all discovered devices are saved as the baseline — no alert is sent.
Subsequent runs alert only on genuinely new MAC addresses.

Configuration via environment variables:
  DISCORD_WEBHOOK  (required)
  LAN_SUBNET       (default: 192.168.1.0/24)
  STATE_FILE       (default: /opt/docker/net-monitor/known_devices.json)
  NMAP_IMAGE       (default: instrumentisto/nmap:latest)
"""
import subprocess, json, os, urllib.request, xml.etree.ElementTree as ET
from datetime import datetime, timezone

WEBHOOK    = os.environ["DISCORD_WEBHOOK"]
LAN        = os.getenv("LAN_SUBNET",  "192.168.1.0/24")
STATE_FILE = os.getenv("STATE_FILE",  "/opt/docker/net-monitor/known_devices.json")
NMAP_IMAGE = os.getenv("NMAP_IMAGE",  "instrumentisto/nmap:latest")

# Vendor keyword → emoji (extend as needed)
VENDOR_EMOJI = {
    "apple":      "🍎",
    "samsung":    "📱",
    "tp-link":    "📡",
    "raspberry":  "🍓",
    "espressif":  "💡",
    "xiaomi":     "📱",
    "huawei":     "📶",
    "brother":    "🖨️",
    "intel":      "💻",
    "google":     "🔵",
    "amazon":     "📦",
    "philips":    "💡",
    "tuya":       "💡",
    "realtek":    "🖧",
}


def vendor_emoji(vendor):
    v = (vendor or "").lower()
    for key, emoji in VENDOR_EMOJI.items():
        if key in v:
            return emoji
    return "🖧"


def nmap_discover():
    """Run nmap -sn via Docker (no host nmap install required)."""
    r = subprocess.run(
        ["docker", "run", "--rm", "--network", "host",
         NMAP_IMAGE, "-sn", LAN, "-oX", "-", "--host-timeout", "5s"],
        capture_output=True, text=True, timeout=120
    )
    hosts = []
    try:
        root = ET.fromstring(r.stdout)
        for host in root.findall("host"):
            if host.find("status").get("state") != "up":
                continue
            ip = mac = vendor = hostname = ""
            for addr in host.findall("address"):
                t = addr.get("addrtype")
                if t == "ipv4":
                    ip = addr.get("addr", "")
                elif t == "mac":
                    mac    = addr.get("addr", "").upper()
                    vendor = addr.get("vendor", "")
            hnames = host.find("hostnames")
            if hnames is not None:
                hn = hnames.find("hostname")
                if hn is not None:
                    hostname = hn.get("name", "")
            if ip:
                # Use MAC as key when available; fall back to IP (e.g. for the host itself)
                key = mac if mac else f"IP:{ip}"
                hosts.append({"ip": ip, "mac": mac, "vendor": vendor,
                               "hostname": hostname, "key": key})
    except ET.ParseError:
        pass
    return hosts


def load_state():
    if os.path.exists(STATE_FILE):
        with open(STATE_FILE) as f:
            return json.load(f)
    return None  # None = first run


def save_state(state):
    os.makedirs(os.path.dirname(STATE_FILE), exist_ok=True)
    with open(STATE_FILE, "w") as f:
        json.dump(state, f, indent=2)


def send_discord(embeds):
    data = json.dumps({"embeds": embeds}).encode("utf-8")
    req  = urllib.request.Request(
        WEBHOOK, data=data,
        headers={"Content-Type": "application/json", "User-Agent": "curl/7.88.1"},
        method="POST",
    )
    urllib.request.urlopen(req, timeout=10)


def main():
    now_iso = datetime.now(timezone.utc).isoformat()
    now_str = datetime.now(timezone.utc).strftime("%d/%m/%Y %H:%M UTC")

    hosts = nmap_discover()
    state = load_state()

    if state is None:
        # First run: register all current devices as baseline, no alert
        state = {}
        for h in hosts:
            state[h["key"]] = {
                "ip": h["ip"], "mac": h["mac"],
                "vendor": h["vendor"], "hostname": h["hostname"],
                "first_seen": now_iso, "last_seen": now_iso,
            }
        save_state(state)

        lines = []
        for h in sorted(hosts, key=lambda x: [int(n) for n in x["ip"].split(".")]):
            emoji      = vendor_emoji(h["vendor"])
            vendor_str = f" — {h['vendor']}" if h["vendor"] else ""
            host_str   = f" `{h['hostname']}`" if h["hostname"] else ""
            mac_str    = f" `{h['mac']}`" if h["mac"] else ""
            lines.append(f"{emoji} `{h['ip']}`{vendor_str}{host_str}{mac_str}")

        send_discord([{
            "title": "🔍 Net Monitor — Initialised",
            "description": f"**{len(hosts)} devices** registered as baseline.\n\n" + "\n".join(lines),
            "color": 0x5865F2,
            "footer": {"text": f"Net Monitor · {now_str}"},
        }])
        print(f"Init: {len(hosts)} devices registered")
        return

    # Normal run: detect new devices
    new_devices = []
    for h in hosts:
        if h["key"] not in state:
            new_devices.append(h)
            state[h["key"]] = {
                "ip": h["ip"], "mac": h["mac"],
                "vendor": h["vendor"], "hostname": h["hostname"],
                "first_seen": now_iso, "last_seen": now_iso,
            }
        else:
            state[h["key"]]["last_seen"] = now_iso
            state[h["key"]]["ip"]        = h["ip"]  # IP may change via DHCP

    save_state(state)

    if new_devices:
        fields = []
        for h in new_devices:
            emoji = vendor_emoji(h["vendor"])
            val   = f"**IP:** `{h['ip']}`\n"
            if h["mac"]:     val += f"**MAC:** `{h['mac']}`\n"
            if h["vendor"]:  val += f"**Vendor:** {h['vendor']}\n"
            if h["hostname"]: val += f"**Hostname:** `{h['hostname']}`"
            fields.append({"name": f"{emoji} New device", "value": val.strip(), "inline": True})

        send_discord([{
            "title": f"🚨 {len(new_devices)} new device(s) detected on {LAN}",
            "color": 0xFF4444,
            "fields": fields,
            "footer": {"text": f"Net Monitor · {now_str}"},
        }])
        print(f"Alert: {len(new_devices)} new device(s)")
    else:
        print(f"OK: {len(hosts)} devices, nothing new")


if __name__ == "__main__":
    main()
