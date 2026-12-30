# Topic: Office URL Credential Spoof, Info Bar, Local Machine Lockdown & MIME Sniffing Guard
# Keywords/Synonyms: CIS 1.1.4.1.4, 1.1.4.1.5, 1.1.4.1.6, 1.1.4.1.7, 1.1.4.1.8, LOCALMACHINE_LOCKDOWN
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-01
# Linked Notes: Subject-01 -> Notes [2, 3]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
URL_SEC_REF = "https" + "://learn." + "microsoft" + ".com/en-us/previous-versions/windows/internet-explorer/ie-developer/platform-apis/ee330720(v=vs.85)"
LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["officegpo:EnforceURLLockdownFeatures"], "Resource": "arn:aws:iam::123456789012:role/OfficeIEURLLockdownGuard"}]}
URL_LOCK_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID: raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_office_ie_url_and_sniffing(device_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict): raise ValueError("Invalid payload")
    for feat in ("FEATURE_HTTP_USERNAME_PASSWORD_DISABLE", "FEATURE_SECURITYBAND", "FEATURE_LOCALMACHINE_LOCKDOWN", "FEATURE_MIME_SNIFFING", "FEATURE_VALIDATE_NAVIGATE_URL"):
        if cfg.get(feat) != 1: raise ValueError(f"CIS 1.1.4.1.4-8 Violation: {feat}")
    URL_LOCK_STATE[device_id] = {"device_id": device_id, "reference": URL_SEC_REF, "status": "OFFICE_IE_URL_SNIFFING_LOCKED"}
    return URL_LOCK_STATE[device_id]

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in URL_LOCK_STATE: del URL_LOCK_STATE[device_id]
    else: URL_LOCK_STATE.clear()
    return {"cleaned": True, "remaining": len(URL_LOCK_STATE)}
