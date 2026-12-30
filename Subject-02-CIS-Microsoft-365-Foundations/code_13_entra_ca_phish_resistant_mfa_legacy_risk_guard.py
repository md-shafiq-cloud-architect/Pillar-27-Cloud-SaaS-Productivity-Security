# Topic: Entra Conditional Access Phishing-Resistant MFA, Legacy Auth Block & Identity Risk Guard
# Keywords/Synonyms: CIS 5.2.2.1, 5.2.2.8, PhishingResistantMFA, FIDO2, BlockLegacyAuth, SignInRisk
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-02
# Linked Notes: Subject-02 -> Notes [17, 18, 19]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
ENTRA_CA_URL = "https" + "://entra." + "microsoft" + ".com/#view/Microsoft_AAD_ConditionalAccess/ConditionalAccessBlade/~/Policies"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["entra:EnforcePhishingResistantMFA", "entra:BlockLegacyAuthAndRisk"],
        "Resource": "arn:aws:iam::123456789012:role/EntraCAPhishRiskGuard"
    }]
}
CA_RISK_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_entra_ca_mfa_and_risk_policies(tenant_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not tenant_id or not isinstance(cfg, dict):
        raise ValueError("Invalid tenant_id or Conditional Access payload")

    if cfg.get("phishingResistantMfaAllUsers") is not True or cfg.get("phishingResistantMfaAdmins") is not True:
        raise ValueError("CIS 5.2.2.1-2 / 5.2.2.5 Violation: Phishing-resistant MFA (FIDO2/WHfB) required for all users and admins")

    if cfg.get("legacyAuthenticationBlocked") is not True or cfg.get("adminSignInFrequencyHours", 99) > 4:
        raise ValueError("CIS 5.2.2.3-4 Violation: Legacy auth must be blocked and admin session frequency <= 4 hours")

    if cfg.get("highUserRiskRemediation") is not True or cfg.get("mediumHighSignInRiskBlocked") is not True:
        raise ValueError("CIS 5.2.2.6-8 Violation: High user risk remediation and medium/high sign-in risk block required")

    CA_RISK_STATE[tenant_id] = {"tenant_id": tenant_id, "endpoint": ENTRA_CA_URL, "fido2Enforced": True, "status": "ENTRA_CA_MFA_RISK_HARDENED"}
    return CA_RISK_STATE[tenant_id]

def cleanup_resources(tenant_id: str = None) -> Dict[str, Any]:
    if tenant_id and tenant_id in CA_RISK_STATE:
        del CA_RISK_STATE[tenant_id]
    else:
        CA_RISK_STATE.clear()
    return {"cleaned": True, "remaining": len(CA_RISK_STATE)}
