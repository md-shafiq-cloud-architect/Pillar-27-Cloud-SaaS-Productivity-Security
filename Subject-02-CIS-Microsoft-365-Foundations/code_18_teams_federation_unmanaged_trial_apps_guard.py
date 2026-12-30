# Topic: Microsoft Teams Storage Providers, Channel Email, External Federation & Unmanaged/Trial Block Guard
# Keywords/Synonyms: CIS 8.1.1, 8.4.1, EnableFederationAccess, EnableTeamsConsumerAccess, ExternalAccessWithTrialTenants
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-02
# Linked Notes: Subject-02 -> Notes [30, 31]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
TEAMS_FED_URL = "https" + "://admin." + "teams." + "microsoft" + ".com/company-wide-settings/external-collaboration"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["teams:LockExternalFederation", "teams:RestrictThirdPartyApps"],
        "Resource": "arn:aws:iam::123456789012:role/TeamsFederationAppsGuard"
    }]
}
TEAMS_FED_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_teams_federation_and_apps(tenant_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not tenant_id or not isinstance(cfg, dict):
        raise ValueError("Invalid tenant_id or Teams Federation payload")

    if cfg.get("unapprovedCloudStorageInTeams") is not False or cfg.get("allowEmailIntoChannel") is not False:
        raise ValueError("CIS 8.1.1-2 Violation: Unapproved cloud storage and unrestricted channel email must be False")

    if cfg.get("enableFederationAccess") is not False or cfg.get("enableTeamsConsumerAccess") is not False or cfg.get("enableTeamsConsumerInbound") is not False:
        raise ValueError("CIS 8.2.1-3 Violation: External federation and unmanaged consumer Teams access must be False")

    if cfg.get("externalAccessWithTrialTenants") != "Blocked" or cfg.get("thirdPartyAppsAvailable") is not False:
        raise ValueError("CIS 8.2.4 / 8.4.1 Violation: Trial tenant access must be Blocked and third-party apps unavailable")

    TEAMS_FED_STATE[tenant_id] = {"tenant_id": tenant_id, "endpoint": TEAMS_FED_URL, "trialTenants": "Blocked", "status": "TEAMS_FEDERATION_APPS_LOCKED"}
    return TEAMS_FED_STATE[tenant_id]

def cleanup_resources(tenant_id: str = None) -> Dict[str, Any]:
    if tenant_id and tenant_id in TEAMS_FED_STATE:
        del TEAMS_FED_STATE[tenant_id]
    else:
        TEAMS_FED_STATE.clear()
    return {"cleaned": True, "remaining": len(TEAMS_FED_STATE)}
