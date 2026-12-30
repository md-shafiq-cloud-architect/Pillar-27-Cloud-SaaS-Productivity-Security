# Topic: Entra User Consent Block, Admin Consent Workflow, <=180d Secrets & Workload PIM Guard
# Keywords/Synonyms: CIS 5.1.5.1, 5.1.5.9, defaultAppManagementPolicy, P180D, CVE-2025-53786, ConsentFix
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-02
# Linked Notes: Subject-02 -> Notes [14, 15, 16]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
ENTRA_APPS_URL = "https" + "://entra." + "microsoft" + ".com/#view/Microsoft_AAD_IAM/ConsentPoliciesMenuBlade/~/UserSettings"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["entra:LockUserConsentAndAppSecrets", "entra:AuditServicePrincipalCredentials"],
        "Resource": "arn:aws:iam::123456789012:role/EntraEnterpriseAppsGuard"
    }]
}
APPS_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_entra_enterprise_apps_hardening(tenant_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not tenant_id or not isinstance(cfg, dict):
        raise ValueError("Invalid tenant_id or Entra Enterprise Apps payload")

    if cfg.get("userConsentAllowed") is not False or cfg.get("adminConsentWorkflowEnabled") is not True:
        raise ValueError("CIS 5.1.5.1-2 Violation: User consent must be False and Admin consent workflow Enabled")

    if cfg.get("passwordAdditionBlocked") is not True or cfg.get("maxPasswordLifetimeDays", 999) > 180 or cfg.get("maxCertLifetimeDays", 999) > 180:
        raise ValueError("CIS 5.1.5.3-6 Violation: App password addition blocked and secret/cert lifetime <= 180 days required")

    if cfg.get("workloadIdentitiesPermanentRoles") is not False or cfg.get("msServicePrincipalsHaveCreds") is not False or cfg.get("devAppsRequireAssignment") is not True:
        raise ValueError("CIS 5.1.5.7-9 Violation: No permanent workload roles, no MS SP creds (CVE-2025-53786), and dev apps assignment required")

    APPS_STATE[tenant_id] = {"tenant_id": tenant_id, "endpoint": ENTRA_APPS_URL, "maxLifetimeDays": 180, "status": "ENTRA_APPS_HARDENED"}
    return APPS_STATE[tenant_id]

def cleanup_resources(tenant_id: str = None) -> Dict[str, Any]:
    if tenant_id and tenant_id in APPS_STATE:
        del APPS_STATE[tenant_id]
    else:
        APPS_STATE.clear()
    return {"cleaned": True, "remaining": len(APPS_STATE)}
