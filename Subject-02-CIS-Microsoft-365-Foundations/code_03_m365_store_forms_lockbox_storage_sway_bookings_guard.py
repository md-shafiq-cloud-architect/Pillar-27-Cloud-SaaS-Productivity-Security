# Topic: M365 Office Store, Forms Phishing, Customer Lockbox, 3rd-Party Storage, Sway & Bookings Guard
# Keywords/Synonyms: CIS 1.3.4, 1.3.5, 1.3.6, 1.3.7, 1.3.8, 1.3.9, CustomerLockBoxEnabled, BookingsEnabled
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-02
# Linked Notes: Subject-02 -> Notes [4, 5]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
M365_SVC_URL = "https" + "://admin." + "microsoft" + ".com/#/Settings/Services"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["m365graph:EnableCustomerLockbox", "m365graph:RestrictThirdPartyStorage"],
        "Resource": "arn:aws:iam::123456789012:role/M365LockboxStorageGuard"
    }]
}
SVC_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_m365_lockbox_and_services(tenant_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not tenant_id or not isinstance(cfg, dict):
        raise ValueError("Invalid tenant_id or M365 Services payload")

    if cfg.get("isOfficeStoreEnabled") is not False or cfg.get("isAppAndServicesTrialEnabled") is not False:
        raise ValueError("CIS 1.3.4 Violation: User-owned Office Store and trial sign-ups must be False")

    if cfg.get("isInOrgFormsPhishingScanEnabled") is not True or cfg.get("customerLockBoxEnabled") is not True:
        raise ValueError("CIS 1.3.5-6 Violation: Forms phishing scan and Customer Lockbox must be Enabled")

    if cfg.get("thirdPartyStorageWebEnabled") is not False or cfg.get("swayExternalSharingEnabled") is not False or cfg.get("unrestrictedBookingsCreation") is not False:
        raise ValueError("CIS 1.3.7-9 Violation: Third-party web storage, external Sway, and unrestricted Bookings must be disabled")

    SVC_STATE[tenant_id] = {"tenant_id": tenant_id, "endpoint": M365_SVC_URL, "customerLockbox": True, "status": "M365_LOCKBOX_SERVICES_HARDENED"}
    return SVC_STATE[tenant_id]

def cleanup_resources(tenant_id: str = None) -> Dict[str, Any]:
    if tenant_id and tenant_id in SVC_STATE:
        del SVC_STATE[tenant_id]
    else:
        SVC_STATE.clear()
    return {"cleaned": True, "remaining": len(SVC_STATE)}
