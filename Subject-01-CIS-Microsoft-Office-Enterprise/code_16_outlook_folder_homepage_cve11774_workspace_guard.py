# Topic: Outlook Folder Home Page URL Block (CVE-2017-11774) & Meeting Workspace Guard
# Keywords/Synonyms: CIS 2.5.4.1, 2.5.7.1, 2.5.10.6.1.2, CVE-2017-11774, webview:disable=1, serverui=2
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-01
# Linked Notes: Subject-01 -> Notes [15, 16]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
CVE_REF_URL = "https" + "://msrc." + "microsoft" + ".com/update-guide/vulnerability/CVE-2017-11774"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["officegpo:BlockOutlookFolderHomePages"],
        "Resource": "arn:aws:iam::123456789012:role/OutlookFolderHomePageGuard"
    }]
}
OUTLOOK_HP_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_outlook_folder_homepage_lock(device_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or Outlook Home Page payload")

    if cfg.get("webviewDisable") != 1 or cfg.get("nondefaultstorescript") != 0:
        raise ValueError("CIS 2.5.4.1/2.5.10.6.1.2 Violation: Block Folder Home Page URL (=1) and non-default store scripts (=0)")

    if cfg.get("serverui") != 2:
        raise ValueError("CIS 2.5.7.1 Violation: Meeting Workspace server list must be Publish default, disallow others (=2)")

    OUTLOOK_HP_STATE[device_id] = {"device_id": device_id, "reference": CVE_REF_URL, "status": "OUTLOOK_FOLDER_HOMEPAGE_LOCKED"}
    return OUTLOOK_HP_STATE[device_id]

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in OUTLOOK_HP_STATE:
        del OUTLOOK_HP_STATE[device_id]
    else:
        OUTLOOK_HP_STATE.clear()
    return {"cleaned": True, "remaining": len(OUTLOOK_HP_STATE)}
