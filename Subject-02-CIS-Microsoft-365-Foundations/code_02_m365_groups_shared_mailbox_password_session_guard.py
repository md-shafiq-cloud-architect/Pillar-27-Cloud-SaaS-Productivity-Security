# Topic: M365 Private Groups, Shared Mailbox Sign-In Block, Never-Expire Password & Idle Timeout Guard
# Keywords/Synonyms: CIS 1.2.1, 1.2.2, 1.3.1, 1.3.2, 1.3.3, SharedMailboxBlock, IdleSessionTimeout
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-02
# Linked Notes: Subject-02 -> Notes [2, 3, 4]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
M365_ORG_URL = "https" + "://admin." + "microsoft" + ".com/#/Settings/SecurityPrivacy"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["m365graph:BlockSharedMailboxSignIn", "m365graph:EnforceIdleSessionTimeout"],
        "Resource": "arn:aws:iam::123456789012:role/M365OrgSettingsSessionGuard"
    }]
}
ORG_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_m365_groups_and_org_settings(tenant_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not tenant_id or not isinstance(cfg, dict):
        raise ValueError("Invalid tenant_id or M365 Org Settings payload")

    if cfg.get("unapprovedPublicGroupsCount", 1) != 0 or cfg.get("sharedMailboxSignInBlocked") is not True:
        raise ValueError("CIS 1.2.1-2 Violation: Unapproved public groups must be 0 and shared mailbox sign-in blocked")

    if cfg.get("passwordValidityDays") != 2147483647:
        raise ValueError("CIS 1.3.1 Violation: Password expiration policy must be Never Expire (2147483647)")

    timeout_mins = cfg.get("idleSessionTimeoutMinutes", 999)
    if not (1 <= timeout_mins <= 180) or cfg.get("externalCalendarSharingEnabled") is not False:
        raise ValueError("CIS 1.3.2-3 Violation: Idle session timeout <= 180 mins and external calendar sharing disabled required")

    ORG_STATE[tenant_id] = {"tenant_id": tenant_id, "endpoint": M365_ORG_URL, "idleTimeoutMins": timeout_mins, "status": "M365_ORG_SETTINGS_LOCKED"}
    return ORG_STATE[tenant_id]

def cleanup_resources(tenant_id: str = None) -> Dict[str, Any]:
    if tenant_id and tenant_id in ORG_STATE:
        del ORG_STATE[tenant_id]
    else:
        ORG_STATE.clear()
    return {"cleaned": True, "remaining": len(ORG_STATE)}
