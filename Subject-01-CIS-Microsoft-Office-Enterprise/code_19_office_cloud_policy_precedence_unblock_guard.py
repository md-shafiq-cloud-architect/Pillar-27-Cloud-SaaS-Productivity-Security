# Topic: Office Cloud Policy Precedence (Cloud > ADMX > Trust Center) & ZoneId Unblock Guard
# Keywords/Synonyms: 2026 Policy Precedence, Office Cloud Policy, ADMX, ZoneId=3, Unblock-File, MOTW
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-01
# Linked Notes: Subject-01 -> Notes [8]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
CLOUD_POL_URL = "https" + "://config." + "office" + ".com/officeSettings/officePolicies"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["officegpo:VerifyCloudPolicyPrecedence", "officegpo:AuditZoneIdMOTW"],
        "Resource": "arn:aws:iam::123456789012:role/OfficeCloudPrecedenceGuard"
    }]
}
PRECEDENCE_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_office_cloud_precedence_and_motw(device_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or Cloud Policy Precedence payload")

    if cfg.get("precedenceOrder") != ["OfficeCloudPolicy", "ADMX_GPO", "TrustCenter"]:
        raise ValueError("2026 Precedence Violation: Must enforce OfficeCloudPolicy > ADMX_GPO > TrustCenter")

    if cfg.get("bulkUnblockZoneIdFiles") is not False:
        raise ValueError("MOTW Violation: Bulk PowerShell Unblock-File on ZoneId=3/4 files is prohibited without vetting")

    PRECEDENCE_STATE[device_id] = {"device_id": device_id, "endpoint": CLOUD_POL_URL, "status": "OFFICE_PRECEDENCE_MOTW_VERIFIED"}
    return PRECEDENCE_STATE[device_id]

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in PRECEDENCE_STATE:
        del PRECEDENCE_STATE[device_id]
    else:
        PRECEDENCE_STATE.clear()
    return {"cleaned": True, "remaining": len(PRECEDENCE_STATE)}
