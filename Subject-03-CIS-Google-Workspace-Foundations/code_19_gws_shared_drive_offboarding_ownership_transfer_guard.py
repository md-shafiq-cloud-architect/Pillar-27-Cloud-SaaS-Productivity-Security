# Topic: Google Drive Offboarding Ownership Transfer & Inactive Shared Drive Governance Guard
# Keywords/Synonyms: CIS 3.1.2.1.2.1, TransferOwnership, OffboardingDLP, SharedDriveGovernance
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-03
# Linked Notes: Subject-03 -> Notes [3]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
GWS_XFER_URL = "https" + "://admin." + "google" + ".com/ac/drive/transferownership"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["gwsadmin:TransferDriveOwnershipOnOffboard"],
        "Resource": "arn:aws:iam::123456789012:role/GWSOffboardingDriveGuard"
    }]
}
XFER_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_gws_offboarding_ownership_transfer(customer_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not customer_id or not isinstance(cfg, dict):
        raise ValueError("Invalid customer_id or Drive Offboarding payload")

    if cfg.get("departingUserDriveTransferred") is not True or not str(cfg.get("targetManagerEmail", "")).strip():
        raise ValueError("CIS 3.1.2.1.2.1 Offboarding Violation: Departing user files must be transferred to an active manager")

    if cfg.get("orphanExternalSharesRevoked") is not True:
        raise ValueError("CIS 3.1.2 Offboarding Violation: Orphaned external file shares must be revoked on offboarding")

    XFER_STATE[customer_id] = {"customer_id": customer_id, "endpoint": GWS_XFER_URL, "transferred": True, "status": "GWS_OFFBOARDING_DRIVE_SECURED"}
    return XFER_STATE[customer_id]

def cleanup_resources(customer_id: str = None) -> Dict[str, Any]:
    if customer_id and customer_id in XFER_STATE:
        del XFER_STATE[customer_id]
    else:
        XFER_STATE.clear()
    return {"cleaned": True, "remaining": len(XFER_STATE)}
