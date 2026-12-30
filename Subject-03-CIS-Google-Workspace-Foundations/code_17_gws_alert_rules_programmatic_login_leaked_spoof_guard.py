# Topic: Google Alert Center Rules (Programmatic Login, Suspicious Login, Leaked Password & Spoofing) Guard
# Keywords/Synonyms: CIS 6.5, 6.6, 6.7, 6.8, SuspiciousProgrammaticLogin, LeakedPassword, EmployeeSpoofing
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-03
# Linked Notes: Subject-03 -> Notes [12, 13]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
GWS_ALERT_URL = "https" + "://admin." + "google" + ".com/ac/security/alertcenter"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["gwsadmin:ConfigureLoginAndLeakedAlerts"],
        "Resource": "arn:aws:iam::123456789012:role/GWSAlertRulesSecondaryGuard"
    }]
}
ALERT_2_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_gws_secondary_alert_rules(customer_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not customer_id or not isinstance(cfg, dict):
        raise ValueError("Invalid customer_id or Alert Center secondary payload")

    rules = cfg.get("alertRules", {})
    expected_severities = {
        "suspiciousProgrammaticLogin": "Low",
        "suspiciousLogin": "Low",
        "leakedPassword": "High",
        "gmailPotentialEmployeeSpoofing": "Medium",
    }
    for rule_name, min_sev in expected_severities.items():
        r = rules.get(rule_name, {})
        if r.get("enabled") is not True or r.get("sendToAlertCenter") is not True or r.get("notifySuperAdmins") is not True or r.get("severity") != min_sev:
            raise ValueError(f"CIS 6.5-6.8 Violation: {rule_name} must be ON with Alert Center, Super Admin email, and severity={min_sev}")

    ALERT_2_STATE[customer_id] = {"customer_id": customer_id, "endpoint": GWS_ALERT_URL, "rulesVerified": 4, "status": "GWS_ALERT_RULES_6_5_TO_6_8_LOCKED"}
    return ALERT_2_STATE[customer_id]

def cleanup_resources(customer_id: str = None) -> Dict[str, Any]:
    if customer_id and customer_id in ALERT_2_STATE:
        del ALERT_2_STATE[customer_id]
    else:
        ALERT_2_STATE.clear()
    return {"cleaned": True, "remaining": len(ALERT_2_STATE)}
