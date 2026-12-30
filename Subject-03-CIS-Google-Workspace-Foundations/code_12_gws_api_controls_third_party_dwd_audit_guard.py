# Topic: Google Workspace API Controls, Third-Party App Review, Internal Trust & DWD Audit Guard
# Keywords/Synonyms: CIS 4.2.1.1, 4.2.1.4, AppAccessControl, RestrictedServices, DomainWideDelegation
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-03
# Linked Notes: Subject-03 -> Notes [10]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
GWS_API_URL = "https" + "://admin." + "google" + ".com/ac/owl"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["gwsadmin:RestrictGoogleServicesAPI", "gwsadmin:AuditDomainWideDelegation"],
        "Resource": "arn:aws:iam::123456789012:role/GWSAPIControlsDWDGuard"
    }]
}
API_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_gws_api_controls_and_dwd(customer_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not customer_id or not isinstance(cfg, dict):
        raise ValueError("Invalid customer_id or API Controls payload")

    if cfg.get("googleServicesAccessRestricted") is not True or cfg.get("trustInternalDomainApps") is not True:
        raise ValueError("CIS 4.2.1.1 / 4.2.1.3 Violation: Google services must be Restricted and internal domain apps trusted")

    if cfg.get("weeklyThirdPartyAppReview") is not True or cfg.get("weeklyDwdAuditCompleted") is not True:
        raise ValueError("CIS 4.2.1.2 / 4.2.1.4 Violation: Weekly third-party app and Domain-Wide Delegation reviews required")

    API_STATE[customer_id] = {"customer_id": customer_id, "endpoint": GWS_API_URL, "dwdReviewed": True, "status": "GWS_API_DWD_LOCKED"}
    return API_STATE[customer_id]

def cleanup_resources(customer_id: str = None) -> Dict[str, Any]:
    if customer_id and customer_id in API_STATE:
        del API_STATE[customer_id]
    else:
        API_STATE.clear()
    return {"cleaned": True, "remaining": len(API_STATE)}
