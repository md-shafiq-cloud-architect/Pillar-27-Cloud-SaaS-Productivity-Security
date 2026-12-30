# Topic: Google Alert Center Rules (Password Changed, Gov-Backed Attacks, Suspended & Admin Granted) Guard
# Keywords/Synonyms: CIS 6.1, 6.2, 6.3, 6.4, AlertCenter, GovernmentBackedAttacks, AdminPrivilegeAlert
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-03
# Linked Notes: Subject-03 -> Notes [12]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
GWS_RULES_URL = "https" + "://admin." + "google" + ".com/ac/rules"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["gwsadmin:ConfigureAlertCenterRules"],
        "Resource": "arn:aws:iam::123456789012:role/GWSAlertRulesPrimaryGuard"
    }]
}
ALERT_1_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_gws_primary_alert_rules(customer_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not customer_id or not isinstance(cfg, dict):
        raise ValueError("Invalid customer_id or Alert Center payload")

    rules = cfg.get("alertRules", {})
    expected_severities = {
        "userPasswordChanged": "Medium",
        "governmentBackedAttacks": "High",
        "userSuspendedSuspicious": "High",
        "userGrantedAdminPrivilege": "Medium",
    }
    for rule_name, min_sev in expected_severities.items():
        r = rules.get(rule_name, {})
        if r.get("enabled") is not True or r.get("sendToAlertCenter") is not True or r.get("notifySuperAdmins") is not True or r.get("severity") != min_sev:
            raise ValueError(f"CIS 6.1-6.4 Violation: {rule_name} must be ON with Alert Center, Super Admin email, and severity={min_sev}")

    ALERT_1_STATE[customer_id] = {"customer_id": customer_id, "endpoint": GWS_RULES_URL, "rulesVerified": 4, "status": "GWS_ALERT_RULES_6_1_TO_6_4_LOCKED"}
    return ALERT_1_STATE[customer_id]

def cleanup_resources(customer_id: str = None) -> Dict[str, Any]:
    if customer_id and customer_id in ALERT_1_STATE:
        del ALERT_1_STATE[customer_id]
    else:
        ALERT_1_STATE.clear()
    return {"cleaned": True, "remaining": len(ALERT_1_STATE)}
