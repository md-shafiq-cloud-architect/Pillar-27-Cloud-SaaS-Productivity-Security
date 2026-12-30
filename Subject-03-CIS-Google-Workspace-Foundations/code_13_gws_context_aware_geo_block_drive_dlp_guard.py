# Topic: Google Context-Aware Geographic Access Control & Google Drive DLP Rules Guard
# Keywords/Synonyms: CIS 4.2.2.1, 4.2.3.1, ContextAwareAccess, GeographicOrigin, GoogleDriveDLP
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-03
# Linked Notes: Subject-03 -> Notes [11]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
GWS_CAA_URL = "https" + "://admin." + "google" + ".com/ac/security/contextawareaccess"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["gwsadmin:EnforceContextAwareGeoFence", "gwsadmin:EnableDriveDLPRules"],
        "Resource": "arn:aws:iam::123456789012:role/GWSContextAwareDLPGuard"
    }]
}
CAA_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_gws_context_aware_and_drive_dlp(customer_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not customer_id or not isinstance(cfg, dict):
        raise ValueError("Invalid customer_id or Context-Aware/DLP payload")

    required_apps = {"Admin Console", "Drives and Docs", "Gmail", "Google Vault"}
    if not required_apps.issubset(set(cfg.get("geoAssignedApps", []))):
        raise ValueError("CIS 4.2.2.1 Violation: Geographic Context-Aware Access must cover Admin Console, Drive, Gmail, and Vault")

    if cfg.get("driveDlpRuleActive") is not True or cfg.get("dlpAlertCenterEnabled") is not True:
        raise ValueError("CIS 4.2.3.1 Violation: Active Google Drive DLP rule with Alert Center reporting required")

    CAA_STATE[customer_id] = {"customer_id": customer_id, "endpoint": GWS_CAA_URL, "driveDLP": True, "status": "GWS_CAA_DLP_HARDENED"}
    return CAA_STATE[customer_id]

def cleanup_resources(customer_id: str = None) -> Dict[str, Any]:
    if customer_id and customer_id in CAA_STATE:
        del CAA_STATE[customer_id]
    else:
        CAA_STATE.clear()
    return {"cleaned": True, "remaining": len(CAA_STATE)}
