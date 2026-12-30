# Topic: Excel 2026 Security Baseline External Link Files, Insecure Protocols, OLE Graph & OrgChart Guard
# Keywords/Synonyms: 2026 M365 Security Baseline, External Link Files, Insecure Protocols, OLE Graph, OrgChart
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-01
# Linked Notes: Subject-01 -> Notes [7]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
M365_BASE_URL = "https" + "://learn." + "microsoft" + ".com/en-us/deployoffice/security/security-baselines"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["officegpo:BlockExternalLinksAndOLE", "officegpo:BlockInsecureProtocols"],
        "Resource": "arn:aws:iam::123456789012:role/Excel2026BaselineGuard"
    }]
}
EXCEL2026_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_excel_2026_baseline_extensions(device_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or Excel 2026 Baseline payload")

    required_blocks = [
        "blockExternalLinkFiles",
        "blockInsecureProtocols",
        "blockOLEGraph",
        "blockOrgChart",
    ]
    for ctrl in required_blocks:
        if cfg.get(ctrl) is not True:
            raise ValueError(f"2026 Excel Baseline Violation: {ctrl} must be True (Blocked)")

    EXCEL2026_STATE[device_id] = {"device_id": device_id, "reference": M365_BASE_URL, "status": "EXCEL_2026_BASELINE_HARDENED"}
    return EXCEL2026_STATE[device_id]

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in EXCEL2026_STATE:
        del EXCEL2026_STATE[device_id]
    else:
        EXCEL2026_STATE.clear()
    return {"cleaned": True, "remaining": len(EXCEL2026_STATE)}
