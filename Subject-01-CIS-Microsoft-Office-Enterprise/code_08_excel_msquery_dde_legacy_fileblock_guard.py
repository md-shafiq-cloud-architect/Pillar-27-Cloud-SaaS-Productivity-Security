# Topic: Excel Untrusted MS Query, DDE Server Block & Legacy File Block Settings Guard
# Keywords/Synonyms: CIS 2.2.4.7.2.1.1, 2.2.4.7.2.2.14, disableddeserverlaunch, openinprotectedview=0
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-01
# Linked Notes: Subject-01 -> Notes [6, 7]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
FILEBLOCK_URL = "https" + "://learn." + "microsoft" + ".com/en-us/deployoffice/security/manage-file-block-settings"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["officegpo:EnforceExcelDDEAndFileBlock"],
        "Resource": "arn:aws:iam::123456789012:role/ExcelDDEFileBlockGuard"
    }]
}
EXCEL_FB_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_excel_dde_and_legacy_fileblock(device_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or Excel DDE/FileBlock payload")

    if cfg.get("enableblockuntrustedmsqueryfiles") != 1 or cfg.get("disableddeserverlaunch") != 1 or cfg.get("disableddeserverlookup") != 1:
        raise ValueError("CIS 2.2.4.7.2.1.1-3 Violation: Untrusted MS Query and DDE launch/lookup must be blocked (=1)")

    blocked_legacy_formats = [
        "dbasefiles", "difandsylkfiles", "xl2macros", "xl2worksheets", "xl3macros", "xl3worksheets",
        "xl4macros", "xl4workbooks", "xl4worksheets", "xl95workbooks", "xl9597workbooksandtemplates",
        "xl9795workbooksandtemplates", "htmlandxmlssfiles",
    ]
    for fmt in blocked_legacy_formats:
        if cfg.get(fmt) != 2:
            raise ValueError(f"CIS 2.2.4.7.2.2 Violation: {fmt} must be set to 2 (Open/Save blocked)")

    if cfg.get("openinprotectedview") != 0:
        raise ValueError("CIS 2.2.4.7.2.2.13 Violation: Blocked files must not open even in Protected View (=0)")

    EXCEL_FB_STATE[device_id] = {"device_id": device_id, "reference": FILEBLOCK_URL, "status": "EXCEL_DDE_FILEBLOCK_LOCKED"}
    return EXCEL_FB_STATE[device_id]

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in EXCEL_FB_STATE:
        del EXCEL_FB_STATE[device_id]
    else:
        EXCEL_FB_STATE.clear()
    return {"cleaned": True, "remaining": len(EXCEL_FB_STATE)}
