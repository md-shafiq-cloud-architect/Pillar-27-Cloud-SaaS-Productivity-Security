# Topic: Office Automatic Updates Lock, Block Flash Activation & Legacy JScript Guard
# Keywords/Synonyms: CIS 1.1.5.1, 1.1.5.2, 1.3.1, 1.3.2, SecGuide.admx, FEATURE_RESTRICT_LEGACY_JSCRIPT
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-01
# Linked Notes: Subject-01 -> Notes [3, 4]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
SECGUIDE_URL = "https" + "://learn." + "microsoft" + ".com/en-us/microsoft-365/security/office-365-security/"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["officegpo:LockOfficeUpdates", "officegpo:BlockFlashAndLegacyJScript"],
        "Resource": "arn:aws:iam::123456789012:role/OfficeUpdatesFlashJScriptGuard"
    }]
}
UPD_FLASH_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_office_updates_flash_and_jscript(device_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or updates/Flash payload")

    if cfg.get("enableautomaticupdates") != 1 or cfg.get("hideenabledisableupdates") != 1:
        raise ValueError("CIS 1.1.5.1-2 Violation: Automatic updates must be enabled (=1) and toggle hidden (=1)")

    if cfg.get("blockFlashActivation") != "Block all Flash activation":
        raise ValueError("CIS 1.3.1 Violation: Block Flash activation in Office documents must be Enabled")

    if cfg.get("restrictLegacyJScriptVal") != 69632:
        raise ValueError("CIS 1.3.2 Violation: FEATURE_RESTRICT_LEGACY_JSCRIPT_PER_SECURITY_ZONE must be 69632")

    UPD_FLASH_STATE[device_id] = {"device_id": device_id, "reference": SECGUIDE_URL, "status": "OFFICE_UPDATES_FLASH_JS_LOCKED"}
    return UPD_FLASH_STATE[device_id]

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in UPD_FLASH_STATE:
        del UPD_FLASH_STATE[device_id]
    else:
        UPD_FLASH_STATE.clear()
    return {"cleaned": True, "remaining": len(UPD_FLASH_STATE)}
