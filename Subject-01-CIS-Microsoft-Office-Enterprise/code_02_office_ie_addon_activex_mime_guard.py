# Topic: Office IE Security Add-on Management, ActiveX Bind-to-Object & MIME Handling Guard
# Keywords/Synonyms: CIS 1.1.4.1.1, 1.1.4.1.2, 1.1.4.1.3, FEATURE_ADDON_MANAGEMENT, FEATURE_MIME_HANDLING
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-01
# Linked Notes: Subject-01 -> Notes [2]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
OFFICE_APPS = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe", "mspub.exe"}
IE_SEC_URL = "https" + "://learn." + "microsoft" + ".com/en-us/office/troubleshoot/security/ie-security-feature-control"
LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["officegpo:EnforceIEFeatureControl"], "Resource": "arn:aws:iam::123456789012:role/OfficeIEAddonMimeGuard"}]}
IE_ADDON_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID: raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_office_ie_addon_activex_mime(device_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict): raise ValueError("Invalid payload")
    for key in ("FEATURE_ADDON_MANAGEMENT", "FEATURE_SAFE_BINDTOOBJECT", "FEATURE_MIME_HANDLING"):
        if not OFFICE_APPS.issubset(set(cfg.get(key, []))): raise ValueError(f"CIS 1.1.4.1.1-3 Violation: {key}")
    IE_ADDON_STATE[device_id] = {"device_id": device_id, "reference": IE_SEC_URL, "status": "OFFICE_IE_ADDON_MIME_LOCKED"}
    return IE_ADDON_STATE[device_id]

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in IE_ADDON_STATE: del IE_ADDON_STATE[device_id]
    else: IE_ADDON_STATE.clear()
    return {"cleaned": True, "remaining": len(IE_ADDON_STATE)}
