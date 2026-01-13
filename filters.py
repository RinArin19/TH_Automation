from config import INTERNAL_IP_PREFIXES, SERVICE_ACCOUNTS

def is_false_positive(event):
    user = event["user"]
    logon_type = event["logon_type"]
    src_ip = event["src_ip"]
    auth = event.get("auth_package", "")

    if not user:
        return True

    if user.endswith("$"):
        return True

    if user in SERVICE_ACCOUNTS:
        return True

    if logon_type not in [2, 10]:
        return True

    if auth.lower() == "kerberos":
        return True

    if src_ip.startswith(INTERNAL_IP_PREFIXES):
        return True

    return False
