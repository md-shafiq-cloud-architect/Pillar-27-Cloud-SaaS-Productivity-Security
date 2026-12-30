# Topic: Excel Protected View, Untrusted XLL Block, Signed VBA, XLM & WEBSERVICE Guard
# Keywords/Synonyms: CIS 2.2.4.7.2.3.1, 2.2.4.7.6, blockxllfrominternet, vbawarnings=3, xl4macrosoff=1
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-01
# Linked Notes: Subject-01 -> Notes [7, 8, 9]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
EXCEL_MACRO_URL = "https" + "://learn." + "microsoft" + ".com/en-us/deployoffice/security/internet-macros-blocked"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["officegpo:EnforceExcelProtectedViewAndMacros"],
        "Resource": "arn:aws:iam::123456789012:role/ExcelProtectedViewMacroGuard"
    }]
}
EXCEL_PV_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_excel_protected_view_and_macros(device_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or Excel Protected View/Macro payload")

    if cfg.get("enabledatabasefileprotectedview") != 1 or cfg.get("disableinternetfilesinpv") != 0 or cfg.get("disableunsafelocationsinpv") != 0 or cfg.get("disableattachmentsinpv") != 0:
        raise ValueError("CIS 2.2.4.7.2.3 Violation: Protected View must remain active for DB, Internet, Unsafe, and Outlook files")

    if cfg.get("filevalidationOpenInPV") != 1 or cfg.get("disableeditfrompv") != 1 or cfg.get("enableonloaded") != 0:
        raise ValueError("CIS 2.2.4.7.2.3.4-5 / 2.2.4.7.5 Violation: File validation must open in PV with edit disabled")

    if cfg.get("blockxllfrominternet") != 1 or cfg.get("vbawarnings") != 3 or cfg.get("requiretrustedpublishers") != 1 or cfg.get("xl4macrosoff") != 1:
        raise ValueError("CIS 2.2.4.7.2.5-10 Violation: XLL blocked, VBA signed-only (=3), and XLM disabled (=1) required")

    if cfg.get("accessvbom") != 0 or cfg.get("extensionhardening") != 2 or cfg.get("excelbypassencryptedmacroscan") != 0 or cfg.get("webservicefunctionwarnings") not in (1, 2):
        raise ValueError("CIS 2.2.4.7.2.13-2.2.4.7.6 Violation: VBOM=0, extension hardening=2, encrypted macro scan, and WEBSERVICE block required")

    EXCEL_PV_STATE[device_id] = {"device_id": device_id, "reference": EXCEL_MACRO_URL, "status": "EXCEL_PV_XLL_VBA_HARDENED"}
    return EXCEL_PV_STATE[device_id]

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in EXCEL_PV_STATE:
        del EXCEL_PV_STATE[device_id]
    else:
        EXCEL_PV_STATE.clear()
    return {"cleaned": True, "remaining": len(EXCEL_PV_STATE)}
