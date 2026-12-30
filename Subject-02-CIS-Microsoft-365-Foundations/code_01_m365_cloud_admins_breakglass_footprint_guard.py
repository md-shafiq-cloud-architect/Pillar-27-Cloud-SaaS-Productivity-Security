# Topic: M365 Cloud-Only Admins, 2 Break-Glass Accounts, 2-4 Global Admins & Footprint Guard
# Keywords/Synonyms: CIS 1.1.1, 1.1.2, 1.1.3, 1.1.4, BreakGlass, onmicrosoft.com, RoleTemplateId
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-02
# Linked Notes: Subject-02 -> Notes [2]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
ENTRA_USERS_URL = "https" + "://entra." + "microsoft" + ".com/#view/Microsoft_AAD_UsersAndTenants/UserManagementMenuBlade/~/AllUsers"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["m365graph:AuditGlobalAdmins", "m365graph:VerifyBreakGlassAccounts"],
        "Resource": "arn:aws:iam::123456789012:role/M365CloudAdminFootprintGuard"
    }]
}
ADMIN_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_m365_admin_hygiene(tenant_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not tenant_id or not isinstance(cfg, dict):
        raise ValueError("Invalid tenant_id or M365 admin payload")

    if cfg.get("onPremSyncEnabledForAdmins") is not False:
        raise ValueError("CIS 1.1.1 Violation: Administrative accounts must be cloud-only (onPremSync=False)")

    if cfg.get("emergencyBreakGlassCount") != 2 or not str(cfg.get("breakGlassDomain", "")).endswith(".onmicrosoft.com"):
        raise ValueError("CIS 1.1.2 Violation: Exactly 2 cloud-only .onmicrosoft.com break-glass accounts required")

    ga_count = cfg.get("globalAdminCount", 0)
    if not (2 <= ga_count <= 4):
        raise ValueError("CIS 1.1.3 Violation: Global Administrator count must be between 2 and 4")

    if cfg.get("adminsHaveProductivityLicenses") is not False:
        raise ValueError("CIS 1.1.4 Violation: Admin accounts must not hold Exchange/Teams/SharePoint licenses")

    ADMIN_STATE[tenant_id] = {"tenant_id": tenant_id, "endpoint": ENTRA_USERS_URL, "globalAdmins": ga_count, "status": "M365_ADMINS_HARDENED"}
    return ADMIN_STATE[tenant_id]

def cleanup_resources(tenant_id: str = None) -> Dict[str, Any]:
    if tenant_id and tenant_id in ADMIN_STATE:
        del ADMIN_STATE[tenant_id]
    else:
        ADMIN_STATE.clear()
    return {"cleaned": True, "remaining": len(ADMIN_STATE)}
