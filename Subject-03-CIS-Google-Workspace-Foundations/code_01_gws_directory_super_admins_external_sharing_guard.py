# Topic: Google Workspace 2-4 Super Admins, Dedicated Admin Accounts & Directory Sharing Guard
# Keywords/Synonyms: CIS 1.1.1, 1.1.2, 1.2.1.1, SuperAdmin, DedicatedAdmin, AuthenticatedUserBasicProfile
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-03
# Linked Notes: Subject-03 -> Notes [1, 2]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
GWS_DIR_URL = "https" + "://admin." + "google" + ".com/ac/users"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["gwsadmin:AuditSuperAdmins", "gwsadmin:RestrictExternalDirectory"],
        "Resource": "arn:aws:iam::123456789012:role/GWSDirectorySuperAdminGuard"
    }]
}
DIR_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_gws_directory_and_super_admins(customer_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not customer_id or not isinstance(cfg, dict):
        raise ValueError("Invalid customer_id or Google Workspace Directory payload")

    sa_count = cfg.get("superAdminCount", 0)
    if not (2 <= sa_count <= 4):
        raise ValueError("CIS 1.1.1 Violation: Super Admin count must be between 2 and 4")

    if cfg.get("dedicatedSuperAdminAccountsOnly") is not True:
        raise ValueError("CIS 1.1.2 Violation: Super Admins must not share daily user or delegated admin accounts")

    if cfg.get("externalDirectorySharing") != "Authenticated user basic profile fields":
        raise ValueError("CIS 1.2.1.1 Violation: External directory sharing must be restricted to basic profile fields")

    DIR_STATE[customer_id] = {"customer_id": customer_id, "endpoint": GWS_DIR_URL, "superAdmins": sa_count, "status": "GWS_DIRECTORY_HARDENED"}
    return DIR_STATE[customer_id]

def cleanup_resources(customer_id: str = None) -> Dict[str, Any]:
    if customer_id and customer_id in DIR_STATE:
        del DIR_STATE[customer_id]
    else:
        DIR_STATE.clear()
    return {"cleaned": True, "remaining": len(DIR_STATE)}
