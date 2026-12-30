# Topic: Excel Corrupt Data Recovery Block, Web Pictures, Links, .xlsx Format & AutoRepublish Guard
# Keywords/Synonyms: CIS 2.2.2.1, 2.2.4.6.3, extractdatadisabled, autohyperlink, disableautorepublish
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-01
# Linked Notes: Subject-01 -> Notes [5]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
EXCEL_SAVE_URL = "https" + "://learn." + "microsoft" + ".com/en-us/deployoffice/security/office-security-guide"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["officegpo:EnforceExcelSaveAndLinks"],
        "Resource": "arn:aws:iam::123456789012:role/ExcelLinksAutoRepublishGuard"
    }]
}
EXCEL_LINK_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_excel_links_and_autorepublish(device_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or Excel options payload")

    if cfg.get("extractdatadisabled") != 1 or cfg.get("donotloadpictures") != 1 or cfg.get("fupdatelink_78_1") != 0:
        raise ValueError("CIS 2.2.2.1-2.2.4.1.2 Violation: Block corrupt extraction, web pictures, and silent link updates")

    if cfg.get("autohyperlink") != 0 or cfg.get("defaultformat") != 51:
        raise ValueError("CIS 2.2.4.5.1.1-2.2.4.6.1 Violation: Disable auto-hyperlinks (=0) and enforce .xlsx (=51)")

    if cfg.get("disableautorepublish") != 1 or cfg.get("disableautorepublishwarning") != 0:
        raise ValueError("CIS 2.2.4.6.2-3 Violation: Disable AutoRepublish (=1) and keep warning alert (=0)")

    EXCEL_LINK_STATE[device_id] = {"device_id": device_id, "reference": EXCEL_SAVE_URL, "status": "EXCEL_LINKS_SAVE_HARDENED"}
    return EXCEL_LINK_STATE[device_id]

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in EXCEL_LINK_STATE:
        del EXCEL_LINK_STATE[device_id]
    else:
        EXCEL_LINK_STATE.clear()
    return {"cleaned": True, "remaining": len(EXCEL_LINK_STATE)}
