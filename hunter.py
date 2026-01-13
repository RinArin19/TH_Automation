import json

# =========================
# CONFIGURATION
# =========================

INTERNAL_IP_PREFIXES = ("10.", "192.168.", "172.16.")
SERVICE_ACCOUNTS = [
    "svc_backup",
    "svc_monitor",
    "sql_service"
]

ALERT_FILE = "alerts.json"   # SIEM alert file (Wazuh / Elastic export)

# =========================
# FALSE POSITIVE FILTER
# =========================

def is_false_positive(event):
    user = event["user"]
    logon_type = event["logon_type"]
    src_ip = event["src_ip"]
    auth = event.get("auth_package", "")

    # Machine accounts
    if user.endswith("$"):
        return True

    # Service accounts
    if user in SERVICE_ACCOUNTS:
        return True

    # Non-human logons
    if logon_type not in [2, 10]:
        return True

    # Kerberos noise
    if auth.lower() == "kerberos":
        return True

    # Internal traffic
    if src_ip.startswith(INTERNAL_IP_PREFIXES):
        return True

    return False

# =========================
# MAIN LOGIC
# =========================

def main():
    with open(ALERT_FILE, "r") as f:
        for line in f:
            raw = json.loads(line)

            # Normalize SIEM alert into event object
            event = {
                "user": raw.get("data", {}).get("win", {}).get("user", ""),
                "src_ip": raw.get("data", {}).get("srcip", ""),
                "logon_type": raw.get("data", {}).get("win", {}).get("logonType", 0),
                "auth_package": raw.get("data", {}).get("win", {}).get("authenticationPackage", ""),
                "count": raw.get("rule", {}).get("frequency", 1),
            }

            # Final gate: false positive exclusion
            if not is_false_positive(event):
                print(f"""
🚨 Suspicious Login Activity Detected

User       : {event['user']}
Source IP  : {event['src_ip']}
Logon Type : {event['logon_type']}
Failures   : {event['count']}
Timeframe  : 5 minutes
""")

# =========================
# ENTRY POINT
# =========================

if __name__ == "__main__":
    main()
