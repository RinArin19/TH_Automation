import json

def read_alerts(file_path):
    with open(file_path, "r") as f:
        for line in f:
            raw = json.loads(line)

            event = {
                "user": raw.get("data", {}).get("win", {}).get("user", ""),
                "src_ip": raw.get("data", {}).get("srcip", ""),
                "logon_type": raw.get("data", {}).get("win", {}).get("logonType", 0),
                "auth_package": raw.get("data", {}).get("win", {}).get("authenticationPackage", ""),
                "count": raw.get("rule", {}).get("frequency", 1),
            }

            yield event
