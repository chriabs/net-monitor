#!/usr/bin/env python3
"""
LAN new device detector — scans the network every 5 minutes via nmap (in Docker,
no host installation needed) and sends an alert when a new device appears.

On first run, all discovered devices are saved as the baseline — no alert is sent.
Subsequent runs alert only on genuinely new MAC addresses.

Notification channels (set any combination — all active channels receive every alert):
  DISCORD_WEBHOOK   — Discord webhook URL
  SLACK_WEBHOOK     — Slack incoming webhook URL
  TELEGRAM_TOKEN    — Telegram bot token
  TELEGRAM_CHAT_ID  — Telegram chat / channel ID
  NTFY_URL          — ntfy topic URL  (e.g. https://ntfy.sh/my-topic)
  PUSHOVER_TOKEN    — Pushover application token
  PUSHOVER_USER     — Pushover user key
  GOTIFY_URL        — Gotify server URL (e.g. http://gotify:80)
  GOTIFY_TOKEN      — Gotify application token

Other settings:
  LAN_SUBNET        (default: 192.168.1.0/24)
  STATE_FILE        (default: /opt/docker/net-monitor/known_devices.json)
  NMAP_IMAGE        (default: instrumentisto/nmap:latest)
"""
import subprocess, json, os, urllib.request, urllib.parse, xml.etree.ElementTree as ET
from datetime import datetime, timezone

# ── Notification channels ─────────────────────────────────────────────────────
DISCORD_WEBHOOK  = os.getenv("DISCORD_WEBHOOK",  "")
SLACK_WEBHOOK    = os.getenv("SLACK_WEBHOOK",    "")
TELEGRAM_TOKEN   = os.getenv("TELEGRAM_TOKEN",   "")
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "")
NTFY_URL         = os.getenv("NTFY_URL",         "")   # full topic URL
PUSHOVER_TOKEN   = os.getenv("PUSHOVER_TOKEN",   "")
PUSHOVER_USER    = os.getenv("PUSHOVER_USER",    "")
GOTIFY_URL       = os.getenv("GOTIFY_URL",       "")
GOTIFY_TOKEN     = os.getenv("GOTIFY_TOKEN",     "")

# ── Scanner settings ──────────────────────────────────────────────────────────
LAN        = os.getenv("LAN_SUBNET",  "192.168.1.0/24")
STATE_FILE = os.getenv("STATE_FILE",  "/opt/docker/net-monitor/known_devices.json")
NMAP_IMAGE = os.getenv("NMAP_IMAGE",  "instrumentisto/nmap:latest")

# Vendor keyword → emoji (extend as needed)
VENDOR_EMOJI = {
    "apple":     "🍎", "samsung":   "📱", "tp-link":  "📡",
    "raspberry": "🍓", "espressif": "💡", "xiaomi":   "📱",
    "huawei":    "📶", "brother":   "🖨️", "intel":    "💻",
    "google":    "🔵", "amazon":    "📦", "philips":  "💡",
    "tuya":      "💡", "realtek":   "🖧",
}


# ── Helpers ───────────────────────────────────────────────────────────────────

def vendor_emoji(vendor):
    v = (vendor or "").lower()
    for key, emoji in VENDOR_EMOJI.items():
        if key in v:
            return emoji
    return "🖧"


def _now():
    return datetime.now(timezone.utc).strftime("%d/%m/%Y %H:%M UTC")


def _post_json(url, payload):
    data = json.dumps(payload).encode()
    req  = urllib.request.Request(
        url, data=data,
        headers={"Content-Type": "application/json", "User-Agent": "net-monitor/1.0"},
        method="POST",
    )
    urllib.request.urlopen(req, timeout=10)


def _fields_to_text(body, fields):
    """Flatten body + fields into plain text for non-embed channels."""
    parts = [body] if body else []
    if fields:
        parts += [f"{f['name']}\n{f['value']}" for f in fields]
    return "\n\n".join(parts)


# ── Per-channel senders ───────────────────────────────────────────────────────

def _discord(title, body, color, fields):
    embed = {"title": title, "color": color, "footer": {"text": f"Net Monitor · {_now()}"}}
    if body:   embed["description"] = body
    if fields: embed["fields"]      = fields
    _post_json(DISCORD_WEBHOOK, {"embeds": [embed]})


def _slack(title, body, fields):
    blocks = [{"type": "header", "text": {"type": "plain_text", "text": title}}]
    if body:
        blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": body}})
    for f in (fields or []):
        blocks.append({"type": "section",
                        "text": {"type": "mrkdwn", "text": f"*{f['name']}*\n{f['value']}"}})
    blocks.append({"type": "context",
                   "elements": [{"type": "mrkdwn", "text": f"Net Monitor · {_now()}"}]})
    _post_json(SLACK_WEBHOOK, {"blocks": blocks})


def _telegram(title, body, fields):
    text = f"*{title}*"
    if body:
        text += f"\n\n{body}"
    for f in (fields or []):
        text += f"\n\n*{f['name']}*\n{f['value']}"
    text += f"\n\n_Net Monitor · {_now()}_"
    _post_json(
        f"https://api.telegram.org/bot{TELEGRAM_TOKEN}/sendMessage",
        {"chat_id": TELEGRAM_CHAT_ID, "text": text, "parse_mode": "Markdown"},
    )


def _ntfy(title, body, fields, color):
    text     = _fields_to_text(body, fields) or title
    priority = "urgent" if color == 0xFF4444 else "default"
    req = urllib.request.Request(
        NTFY_URL, data=text.encode(),
        headers={
            "Title":        title,
            "Priority":     priority,
            "Content-Type": "text/plain",
            "User-Agent":   "net-monitor/1.0",
        },
        method="POST",
    )
    urllib.request.urlopen(req, timeout=10)


def _pushover(title, body, fields, color):
    text     = _fields_to_text(body, fields) or title
    priority = 1 if color == 0xFF4444 else 0   # high for alerts, normal for info
    data = urllib.parse.urlencode({
        "token":   PUSHOVER_TOKEN,
        "user":    PUSHOVER_USER,
        "title":   title,
        "message": text,
        "priority": priority,
    }).encode()
    req = urllib.request.Request(
        "https://api.pushover.net/1/messages.json", data=data, method="POST"
    )
    urllib.request.urlopen(req, timeout=10)


def _gotify(title, body, fields, color):
    text     = _fields_to_text(body, fields) or title
    priority = 8 if color == 0xFF4444 else 4   # high for alerts, normal for info
    _post_json(
        f"{GOTIFY_URL.rstrip('/')}/message?token={GOTIFY_TOKEN}",
        {"title": title, "message": text, "priority": priority},
    )


# ── Unified notifier ──────────────────────────────────────────────────────────

def notify(title, body="", color=0x5865F2, fields=None):
    """Send to every configured channel. Errors in one channel don't block others."""
    channels = [
        (bool(DISCORD_WEBHOOK),                   lambda: _discord(title, body, color, fields)),
        (bool(SLACK_WEBHOOK),                     lambda: _slack(title, body, fields)),
        (bool(TELEGRAM_TOKEN and TELEGRAM_CHAT_ID), lambda: _telegram(title, body, fields)),
        (bool(NTFY_URL),                          lambda: _ntfy(title, body, fields, color)),
        (bool(PUSHOVER_TOKEN and PUSHOVER_USER),  lambda: _pushover(title, body, fields, color)),
        (bool(GOTIFY_URL and GOTIFY_TOKEN),       lambda: _gotify(title, body, fields, color)),
    ]
    active = [(fn) for enabled, fn in channels if enabled]

    if not active:
        print("WARNING: no notification channel configured — set at least one of: "
              "DISCORD_WEBHOOK, SLACK_WEBHOOK, TELEGRAM_TOKEN, NTFY_URL, PUSHOVER_TOKEN, GOTIFY_URL")
        return

    for fn in active:
        try:
            fn()
        except Exception as e:
            print(f"Notification error: {e}")


# ── Scanner ───────────────────────────────────────────────────────────────────

def nmap_discover():
    r = subprocess.run(
        ["docker", "run", "--rm", "--network", "host",
         NMAP_IMAGE, "-sn", LAN, "-oX", "-", "--host-timeout", "5s"],
        capture_output=True, text=True, timeout=120,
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
    return None   # None = first run


def save_state(state):
    os.makedirs(os.path.dirname(STATE_FILE), exist_ok=True)
    with open(STATE_FILE, "w") as f:
        json.dump(state, f, indent=2)


# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    now_iso = datetime.now(timezone.utc).isoformat()

    hosts = nmap_discover()
    state = load_state()

    if state is None:
        # First run: register baseline, no alert
        state = {}
        for h in hosts:
            state[h["key"]] = {
                "ip": h["ip"], "mac": h["mac"], "vendor": h["vendor"],
                "hostname": h["hostname"], "first_seen": now_iso, "last_seen": now_iso,
            }
        save_state(state)

        lines = []
        for h in sorted(hosts, key=lambda x: [int(n) for n in x["ip"].split(".")]):
            emoji      = vendor_emoji(h["vendor"])
            vendor_str = f" — {h['vendor']}" if h["vendor"] else ""
            host_str   = f" `{h['hostname']}`" if h["hostname"] else ""
            mac_str    = f" `{h['mac']}`" if h["mac"] else ""
            lines.append(f"{emoji} `{h['ip']}`{vendor_str}{host_str}{mac_str}")

        notify(
            title="🔍 Net Monitor — Initialised",
            body=f"**{len(hosts)} devices** registered as baseline.\n\n" + "\n".join(lines),
            color=0x5865F2,
        )
        print(f"Init: {len(hosts)} devices registered")
        return

    # Normal run: detect new devices
    new_devices = []
    for h in hosts:
        if h["key"] not in state:
            new_devices.append(h)
            state[h["key"]] = {
                "ip": h["ip"], "mac": h["mac"], "vendor": h["vendor"],
                "hostname": h["hostname"], "first_seen": now_iso, "last_seen": now_iso,
            }
        else:
            state[h["key"]]["last_seen"] = now_iso
            state[h["key"]]["ip"]        = h["ip"]

    save_state(state)

    if new_devices:
        fields = []
        for h in new_devices:
            emoji = vendor_emoji(h["vendor"])
            val   = f"**IP:** `{h['ip']}`\n"
            if h["mac"]:      val += f"**MAC:** `{h['mac']}`\n"
            if h["vendor"]:   val += f"**Vendor:** {h['vendor']}\n"
            if h["hostname"]: val += f"**Hostname:** `{h['hostname']}`"
            fields.append({"name": f"{emoji} New device", "value": val.strip(), "inline": True})

        notify(
            title=f"🚨 {len(new_devices)} new device(s) detected on {LAN}",
            color=0xFF4444,
            fields=fields,
        )
        print(f"Alert: {len(new_devices)} new device(s)")
    else:
        print(f"OK: {len(hosts)} devices, nothing new")


if __name__ == "__main__":
    main()
