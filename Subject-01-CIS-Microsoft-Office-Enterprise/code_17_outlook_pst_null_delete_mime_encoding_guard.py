# Topic: Outlook PST Null Data on Delete & MIME Plain Text Encoding Enforcement Guard
# Keywords/Synonyms: CIS 2.5.9.2.1, 2.5.10.4.2.2, pstnullfreeondelete=1, message plain format mime=1
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-01
# Linked Notes: Subject-01 -> Notes [16]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
PST_SPEC_URL = "https" + "://learn." + "microsoft" + ".com/en-us/deployoffice/security/office-security-guide"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["officegpo:EnforcePSTNullDeleteAndMIME"],
        "Resource": "arn:aws:iam::123456789012:role/OutlookPSTNullMIMEGuard"
    }]
}
PST_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_outlook_pst_null_delete_and_mime(device_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or Outlook PST/MIME payload")

    if cfg.get("pstnullfreeondelete") != 1:
        raise ValueError("CIS 2.5.9.2.1 Violation: PST Null Data on Delete must be Enabled (=1) to wipe deleted items")

    if cfg.get("messagePlainFormatMime") != 1:
        raise ValueError("CIS 2.5.10.4.2.2 Violation: Plain text emails must use MIME (=1) instead of UUENCODE")

    PST_STATE[device_id] = {"device_id": device_id, "reference": PST_SPEC_URL, "status": "OUTLOOK_PST_NULL_MIME_HARDENED"}
    return PST_STATE[device_id]

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in PST_STATE:
        del PST_STATE[device_id]
    else:
        PST_STATE.clear()
    return {"cleaned": True, "remaining": len(PST_STATE)}
