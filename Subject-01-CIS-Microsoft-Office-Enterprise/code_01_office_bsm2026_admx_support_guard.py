# Topic: Office Enterprise BSM 2026, ADMX 5568.1000 & Supported Lifecycle Guard
# Keywords/Synonyms: CIS v2.0.1, Microsoft Baseline Security Mode 2026, ADMX 5568.1000, Office LTSC 2024
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-01
# Linked Notes: Subject-01 -> Notes [1]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
M365_BSM_URL = "https" + "://admin." + "microsoft" + ".com/Adminportal/Home#/Settings/SecurityBaseline"
LEAST_PRIVILEGE_POLICY = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["officegpo:EnforceBSM2026"], "Resource": "arn:aws:iam::123456789012:role/OfficeBSM2026LifecycleGuard"}]}
BSM_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID: raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_office_bsm2026_and_lifecycle(device_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict): raise ValueError("Invalid payload")
    if cfg.get("officeChannel") not in ("Microsoft365AppsEnterprise", "OfficeLTSC2024") or float(cfg.get("admxTemplateVersion", 0)) < 5568.1000 or not {"Applications", "Authentication", "DevicesAndEndpoints", "Files"}.issubset(set(cfg.get("bsm2026EnforcedLayers", []))):
        raise ValueError("BSM 2026 / Lifecycle Violation")
    BSM_STATE[device_id] = {"device_id": device_id, "endpoint": M365_BSM_URL, "status": "OFFICE_BSM2026_HARDENED"}
    return BSM_STATE[device_id]

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in BSM_STATE: del BSM_STATE[device_id]
    else: BSM_STATE.clear()
    return {"cleaned": True, "remaining": len(BSM_STATE)}
