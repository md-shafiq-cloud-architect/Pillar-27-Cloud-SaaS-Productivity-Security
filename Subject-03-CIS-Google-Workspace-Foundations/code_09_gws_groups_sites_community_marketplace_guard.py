# Topic: Google Groups Privacy, Admin-Only Creation, Sites Off, External Groups Off & Marketplace Guard
# Keywords/Synonyms: CIS 3.1.6.1, 3.1.9.1.1, GroupsPrivate, GoogleSitesOff, MarketplaceAllowlist
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-03
# Linked Notes: Subject-03 -> Notes [8, 9]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
GWS_GRP_URL = "https" + "://admin." + "google" + ".com/ac/apps/groups"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["gwsadmin:LockGroupsAndSites", "gwsadmin:RestrictMarketplaceApps"],
        "Resource": "arn:aws:iam::123456789012:role/GWSGroupsSitesMarketplaceGuard"
    }]
}
GRP_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_gws_groups_sites_and_marketplace(customer_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not customer_id or not isinstance(cfg, dict):
        raise ValueError("Invalid customer_id or Groups/Sites/Marketplace payload")

    if cfg.get("outsideGroupAccess") != "Private" or cfg.get("groupCreationScope") != "Only organization admins can create groups":
        raise ValueError("CIS 3.1.6.1-2 Violation: Outside group access must be Private and only org admins can create groups")

    if cfg.get("groupOwnersAllowExternal") is not False or cfg.get("defaultViewConversations") != "All group members":
        raise ValueError("CIS 3.1.6.2-3 Violation: External group members disallowed and default view restricted to group members")

    if cfg.get("googleSitesEnabled") is not False or cfg.get("externalGoogleGroupsEnabled") is not False or cfg.get("marketplaceAllowlistOnly") is not True:
        raise ValueError("CIS 3.1.7.1 / 3.1.8.1 / 3.1.9.1.1 Violation: Google Sites OFF, external Groups OFF, and Marketplace allowlist required")

    GRP_STATE[customer_id] = {"customer_id": customer_id, "endpoint": GWS_GRP_URL, "sitesOff": True, "status": "GWS_GROUPS_SITES_MARKETPLACE_LOCKED"}
    return GRP_STATE[customer_id]

def cleanup_resources(customer_id: str = None) -> Dict[str, Any]:
    if customer_id and customer_id in GRP_STATE:
        del GRP_STATE[customer_id]
    else:
        GRP_STATE.clear()
    return {"cleaned": True, "remaining": len(GRP_STATE)}
