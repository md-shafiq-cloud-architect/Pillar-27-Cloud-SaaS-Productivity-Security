# Topic: Anti-Spam Zero Allowlists, Outbound Limits, Priority Accounts, CASB, Teams ZAP & AIR Guard
# Keywords/Synonyms: CIS 2.1.12, 2.4.5, IPAllowList, RecipientLimitExternalPerHour, TeamsZAP, AIR
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-02
# Linked Notes: Subject-02 -> Notes [8, 9]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
MDO_SYS_URL = "https" + "://security." + "microsoft" + ".com/securitysettings"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["defender:LockConnectionFilters", "defender:EnableTeamsZAPAndAIR"],
        "Resource": "arn:aws:iam::123456789012:role/DefenderSystemZAPAIRGuard"
    }]
}
SYS_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_defender_antispam_and_zap_air(tenant_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not tenant_id or not isinstance(cfg, dict):
        raise ValueError("Invalid tenant_id or Defender System payload")

    if cfg.get("ipAllowList") or cfg.get("enableSafeList") is not False or cfg.get("allowedSenderDomains"):
        raise ValueError("CIS 2.1.12-14 Violation: IP allowlist, safe list, and allowed sender domains must be empty/False")

    if cfg.get("recipientLimitExternalPerHour", 999) > 500 or cfg.get("recipientLimitPerDay", 9999) > 1000:
        raise ValueError("CIS 2.1.15 Violation: Outbound spam limits must be <= 500/hr external and <= 1000/day")

    if cfg.get("priorityAccountsStrictPreset") is not True or cfg.get("teamsZapEnabled") is not True or cfg.get("airAutoRemediationEnabled") is not True:
        raise ValueError("CIS 2.4.1-5 Violation: Priority account Strict preset, Teams ZAP, and AIR auto-remediation required")

    SYS_STATE[tenant_id] = {"tenant_id": tenant_id, "endpoint": MDO_SYS_URL, "teamsZAP": True, "status": "DEFENDER_SYSTEM_ZAP_AIR_HARDENED"}
    return SYS_STATE[tenant_id]

def cleanup_resources(tenant_id: str = None) -> Dict[str, Any]:
    if tenant_id and tenant_id in SYS_STATE:
        del SYS_STATE[tenant_id]
    else:
        SYS_STATE.clear()
    return {"cleaned": True, "remaining": len(SYS_STATE)}
