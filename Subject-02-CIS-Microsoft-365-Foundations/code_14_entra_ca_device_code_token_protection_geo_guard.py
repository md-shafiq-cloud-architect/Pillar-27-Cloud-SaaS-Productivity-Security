# Topic: Entra CA Managed Device, Device Code Block, Token Protection, Geo Fence & Guest Reauth Guard
# Keywords/Synonyms: CIS 5.2.2.9, 5.2.2.18, DeviceCodeFlow, TokenProtection, NamedLocations, Guest24h
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-02
# Linked Notes: Subject-02 -> Notes [19, 20, 21, 22]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
ENTRA_LOC_URL = "https" + "://entra." + "microsoft" + ".com/#view/Microsoft_AAD_ConditionalAccess/ConditionalAccessBlade/~/NamedLocations"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["entra:EnforceTokenProtectionAndGeoFence", "entra:BlockDeviceCodeFlow"],
        "Resource": "arn:aws:iam::123456789012:role/EntraCATokenGeoGuard"
    }]
}
CA_TOK_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_entra_ca_token_and_device_flows(tenant_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not tenant_id or not isinstance(cfg, dict):
        raise ValueError("Invalid tenant_id or CA Token/Geo payload")

    if cfg.get("managedDeviceForAuth") is not True or cfg.get("managedDeviceForSecurityInfo") is not True:
        raise ValueError("CIS 5.2.2.9-10 Violation: Compliant/Hybrid-joined device required for auth and security info registration")

    if cfg.get("deviceCodeFlowBlocked") is not True or cfg.get("authenticationTransferBlocked") is not True or cfg.get("tokenProtectionEnforced") is not True:
        raise ValueError("CIS 5.2.2.12 / 5.2.2.16-17 Violation: Device code flow blocked, auth transfer blocked, and Token Protection required")

    if cfg.get("exclusionaryGeoBlockEnabled") is not True or cfg.get("memberReauthDays", 99) > 7 or cfg.get("guestReauthHours", 99) > 24:
        raise ValueError("CIS 5.2.2.13-18 Violation: Geo-blocking active, member reauth <= 7 days, and guest reauth <= 24 hours required")

    CA_TOK_STATE[tenant_id] = {"tenant_id": tenant_id, "endpoint": ENTRA_LOC_URL, "tokenProtection": True, "status": "ENTRA_CA_TOKEN_GEO_LOCKED"}
    return CA_TOK_STATE[tenant_id]

def cleanup_resources(tenant_id: str = None) -> Dict[str, Any]:
    if tenant_id and tenant_id in CA_TOK_STATE:
        del CA_TOK_STATE[tenant_id]
    else:
        CA_TOK_STATE.clear()
    return {"cleaned": True, "remaining": len(CA_TOK_STATE)}
