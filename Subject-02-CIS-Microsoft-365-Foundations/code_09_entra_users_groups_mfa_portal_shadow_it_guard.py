# Topic: Entra Legacy MFA Disable, App Registration Block, Shadow IT Tenants & Group Creation Guard
# Keywords/Synonyms: CIS 5.1.2.1, 5.1.3.4, AllowedToCreateApps, AllowedToCreateTenants, EnableGroupCreation
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-02
# Linked Notes: Subject-02 -> Notes [11, 12, 13]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
ENTRA_SET_URL = "https" + "://entra." + "microsoft" + ".com/#view/Microsoft_AAD_UsersAndTenants/UserManagementMenuBlade/~/UserSettings"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["entra:LockUserAndGroupCreation", "entra:RestrictEntraPortalAccess"],
        "Resource": "arn:aws:iam::123456789012:role/EntraUserGroupHardeningGuard"
    }]
}
ENTRA_UG_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_entra_users_and_groups_lockdown(tenant_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not tenant_id or not isinstance(cfg, dict):
        raise ValueError("Invalid tenant_id or Entra User/Group payload")

    if cfg.get("perUserMfaDisabled") is not True or cfg.get("allowedToCreateApps") is not False or cfg.get("allowedToCreateTenants") is not False:
        raise ValueError("CIS 5.1.2.1-3 Violation: Legacy per-user MFA disabled, app registration=False, and tenant creation=False required")

    if cfg.get("restrictNonAdminPortalAccess") is not True or cfg.get("showKeepUserSignedIn") is not False or cfg.get("allowedToSignUpEmailSubscriptions") is not False:
        raise ValueError("CIS 5.1.2.4-7 Violation: Entra portal restricted, KMSI hidden, and self-service sign-ups disabled required")

    if cfg.get("allowedToCreateSecurityGroups") is not False or cfg.get("enableM365GroupCreation") is not False:
        raise ValueError("CIS 5.1.3.1/5.1.3.4 Violation: Non-admin Security and M365 group creation must be False")

    ENTRA_UG_STATE[tenant_id] = {"tenant_id": tenant_id, "endpoint": ENTRA_SET_URL, "appRegistration": False, "status": "ENTRA_USERS_GROUPS_LOCKED"}
    return ENTRA_UG_STATE[tenant_id]

def cleanup_resources(tenant_id: str = None) -> Dict[str, Any]:
    if tenant_id and tenant_id in ENTRA_UG_STATE:
        del ENTRA_UG_STATE[tenant_id]
    else:
        ENTRA_UG_STATE.clear()
    return {"cleaned": True, "remaining": len(ENTRA_UG_STATE)}
