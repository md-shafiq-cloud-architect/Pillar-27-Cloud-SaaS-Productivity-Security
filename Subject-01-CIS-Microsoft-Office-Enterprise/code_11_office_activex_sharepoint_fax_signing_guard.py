# Topic: Office ActiveX Initialization, SharePoint Polling, Internet Fax & Signing Guard
# Keywords/Synonyms: CIS 2.3.27.4, 2.3.27.20, 2.3.28.2, 2.3.29.1.1, 2.3.31.1, disableallactivex
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-01
# Linked Notes: Subject-01 -> Notes [12, 13, 14]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
ACTIVEX_URL = "https" + "://learn." + "microsoft" + ".com/en-us/deployoffice/security/office-security-guide"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["officegpo:DisableActiveXAndFax", "officegpo:EnforceXMLDSIG"],
        "Resource": "arn:aws:iam::123456789012:role/OfficeActiveXSigningGuard"
    }]
}
ACTIVEX_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_office_activex_fax_and_signing(device_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or ActiveX/Signing payload")

    if cfg.get("uficontrols") != 6 or cfg.get("disableallactivex") != 1:
        raise ValueError("CIS 2.3.27.4/20 Violation: ActiveX initialization=6 and Disable All ActiveX=1 required")

    if cfg.get("linkpublishingdisabled") != 1 or cfg.get("nofax") != 1:
        raise ValueError("CIS 2.3.28.2/2.3.29.1.1 Violation: SharePoint link polling=1 and Internet Fax=1 disabled required")

    if cfg.get("enablecreationofweakxpasignatures") != 0 or cfg.get("suppressextsigningservice") != 1:
        raise ValueError("CIS 2.3.31.1-2 Violation: Legacy weak signatures=0 and external signature services suppressed=1 required")

    ACTIVEX_STATE[device_id] = {"device_id": device_id, "reference": ACTIVEX_URL, "status": "OFFICE_ACTIVEX_SIGNING_LOCKED"}
    return ACTIVEX_STATE[device_id]

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in ACTIVEX_STATE:
        del ACTIVEX_STATE[device_id]
    else:
        ACTIVEX_STATE.clear()
    return {"cleaned": True, "remaining": len(ACTIVEX_STATE)}
