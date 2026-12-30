# Topic: Microsoft Intune Default Non-Compliant Marking & Personally Owned (BYOD) Block Guard
# Keywords/Synonyms: CIS 4.1, 4.2, secureByDefault, DevicePlatformRestriction, PersonallyOwnedBlock
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-02
# Linked Notes: Subject-02 -> Notes [11]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
INTUNE_URL = "https" + "://intune." + "microsoft" + ".com/#view/Microsoft_Intune_DeviceSettings/DevicesMenu/~/compliance"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["intune:EnforceNonCompliantDefault", "intune:BlockPersonalBYODEnrollment"],
        "Resource": "arn:aws:iam::123456789012:role/IntuneDefaultBYODGuard"
    }]
}
INTUNE_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_intune_compliance_and_byod_block(tenant_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not tenant_id or not isinstance(cfg, dict):
        raise ValueError("Invalid tenant_id or Intune compliance payload")

    if cfg.get("secureByDefaultNonCompliant") is not True:
        raise ValueError("CIS 4.1 Violation: Devices without a compliance policy must be marked Not Compliant (secureByDefault=True)")

    if cfg.get("personallyOwnedEnrollmentBlocked") is not True:
        raise ValueError("CIS 4.2 Violation: Device enrollment for personally owned (BYOD) devices must be blocked by default")

    INTUNE_STATE[tenant_id] = {"tenant_id": tenant_id, "endpoint": INTUNE_URL, "byodBlocked": True, "status": "INTUNE_COMPLIANCE_BYOD_LOCKED"}
    return INTUNE_STATE[tenant_id]

def cleanup_resources(tenant_id: str = None) -> Dict[str, Any]:
    if tenant_id and tenant_id in INTUNE_STATE:
        del INTUNE_STATE[tenant_id]
    else:
        INTUNE_STATE.clear()
    return {"cleaned": True, "remaining": len(INTUNE_STATE)}
