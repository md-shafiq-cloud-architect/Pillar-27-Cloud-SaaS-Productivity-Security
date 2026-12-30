# Topic: Google Web Session <=12h & Google Cloud Console/SDK <=16h Security Key Reauth Guard
# Keywords/Synonyms: CIS 4.2.4.1, 4.2.5.1, WebSession12h, GoogleCloudSession16h, SecurityKeyReauth
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-03
# Linked Notes: Subject-03 -> Notes [11]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
GWS_SESS_URL = "https" + "://admin." + "google" + ".com/ac/security/sessioncontrol"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["gwsadmin:CapWebSession12h", "gwsadmin:EnforceCloudSessionSecurityKey"],
        "Resource": "arn:aws:iam::123456789012:role/GWSSessionControlGuard"
    }]
}
SESS_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_gws_session_controls(customer_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not customer_id or not isinstance(cfg, dict):
        raise ValueError("Invalid customer_id or Session Control payload")

    web_hrs = cfg.get("webSessionDurationHours", 999)
    if not (1 <= web_hrs <= 12):
        raise ValueError("CIS 4.2.4.1 Violation: Google Web session duration must be <= 12 hours")

    cloud_hrs = cfg.get("cloudSessionDurationHours", 999)
    if not (1 <= cloud_hrs <= 16) or cfg.get("cloudReauthMethod") != "Security key" or cfg.get("exemptTrustedApps") is not False:
        raise ValueError("CIS 4.2.5.1 Violation: Cloud session <= 16h with Security key reauth and Exempt Trusted apps=False required")

    SESS_STATE[customer_id] = {"customer_id": customer_id, "endpoint": GWS_SESS_URL, "webHours": web_hrs, "cloudHours": cloud_hrs, "status": "GWS_SESSIONS_HARDENED"}
    return SESS_STATE[customer_id]

def cleanup_resources(customer_id: str = None) -> Dict[str, Any]:
    if customer_id and customer_id in SESS_STATE:
        del SESS_STATE[customer_id]
    else:
        SESS_STATE.clear()
    return {"cleaned": True, "remaining": len(SESS_STATE)}
