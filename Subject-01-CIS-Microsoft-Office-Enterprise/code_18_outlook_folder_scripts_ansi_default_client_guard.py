# Topic: Outlook Public/Shared Folder Scripts Block, ANSI Drag-Drop & Default Client Guard
# Keywords/Synonyms: CIS 2.5.10.6.1.3, 2.5.10.6.3, publicfolderscript=0, msgformat=0, check default client=1
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-01
# Linked Notes: Subject-01 -> Notes [16]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
OUTLOOK_ADV_URL = "https" + "://learn." + "microsoft" + ".com/en-us/deployoffice/security/office-security-guide"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["officegpo:BlockFolderScriptsAndEnforceANSI"],
        "Resource": "arn:aws:iam::123456789012:role/OutlookFolderScriptANSIGuard"
    }]
}
OUTLOOK_ADV_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_outlook_folder_scripts_and_ansi(device_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or Outlook Advanced payload")

    if cfg.get("publicfolderscript") != 0 or cfg.get("sharedfolderscript") != 0:
        raise ValueError("CIS 2.5.10.6.1.3-4 Violation: Public and Shared folder object model scripts must be blocked (=0)")

    if cfg.get("msgformat") != 0:
        raise ValueError("CIS 2.5.10.6.1.5 Violation: Drag-dropped emails must use ANSI (=0) to prevent homograph spoofing")

    if cfg.get("checkDefaultClient") != 1:
        raise ValueError("CIS 2.5.10.6.3 Violation: Outlook must be enforced as default E-mail/Contacts/Calendar client (=1)")

    OUTLOOK_ADV_STATE[device_id] = {"device_id": device_id, "reference": OUTLOOK_ADV_URL, "status": "OUTLOOK_SCRIPTS_ANSI_LOCKED"}
    return OUTLOOK_ADV_STATE[device_id]

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in OUTLOOK_ADV_STATE:
        del OUTLOOK_ADV_STATE[device_id]
    else:
        OUTLOOK_ADV_STATE.clear()
    return {"cleaned": True, "remaining": len(OUTLOOK_ADV_STATE)}
