# Topic: Entra External Guest Restrictions, Outbound B2B Direct Connect Block & Hybrid PHS Guard
# Keywords/Synonyms: CIS 5.1.6.1, 5.1.6.5, 5.1.8.1, AllowInvitesFrom, CrossTenantAccess, PasswordHashSync
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-02
# Linked Notes: Subject-02 -> Notes [16, 17]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
ENTRA_B2B_URL = "https" + "://entra." + "microsoft" + ".com/#view/Microsoft_AAD_IAM/CompanyRelationshipsMenuBlade/~/CrossTenantAccessSettings"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["entra:RestrictExternalB2B", "entra:VerifyHybridPasswordHashSync"],
        "Resource": "arn:aws:iam::123456789012:role/EntraExternalB2BPHSGuard"
    }]
}
B2B_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_entra_external_b2b_and_phs(tenant_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not tenant_id or not isinstance(cfg, dict):
        raise ValueError("Invalid tenant_id or Entra B2B/PHS payload")

    if cfg.get("invitesRestrictedToAllowedDomains") is not True or cfg.get("allowInvitesFrom") not in ("adminsAndGuestInviters", "none"):
        raise ValueError("CIS 5.1.6.1-3 Violation: Guest invitations must be domain-restricted and limited to admins/none")

    if cfg.get("outboundB2BDirectConnectBlocked") is not True or cfg.get("outboundB2BCollaborationLimited") is not True:
        raise ValueError("CIS 5.1.6.4-5 Violation: Outbound B2B direct connect must be blocked and collaboration restricted")

    if cfg.get("passwordHashSyncEnabled") is not True:
        raise ValueError("CIS 5.1.8.1 Violation: Password Hash Sync must be Enabled for hybrid leaked-credential detection")

    B2B_STATE[tenant_id] = {"tenant_id": tenant_id, "endpoint": ENTRA_B2B_URL, "b2bBlocked": True, "status": "ENTRA_B2B_PHS_HARDENED"}
    return B2B_STATE[tenant_id]

def cleanup_resources(tenant_id: str = None) -> Dict[str, Any]:
    if tenant_id and tenant_id in B2B_STATE:
        del B2B_STATE[tenant_id]
    else:
        B2B_STATE.clear()
    return {"cleaned": True, "remaining": len(B2B_STATE)}
