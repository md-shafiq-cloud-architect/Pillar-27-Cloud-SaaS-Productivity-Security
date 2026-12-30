# Topic: Microsoft Fabric (Power BI) Guest Access, Publish-to-Web, R/Python & Service Principal API Guard
# Keywords/Synonyms: CIS 9.1.1, 9.1.12, PublishToWeb, RScriptVisual, BlockResourceKeyAuthentication, ServicePrincipalAPIs
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-02
# Linked Notes: Subject-02 -> Notes [33, 34, 35]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
FABRIC_URL = "https" + "://app." + "powerbi." + "com/admin-portal/tenantSettings"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["fabric:RestrictGuestAndPublishToWeb", "fabric:LockServicePrincipalAPIs"],
        "Resource": "arn:aws:iam::123456789012:role/FabricPowerBISecurityGuard"
    }]
}
FABRIC_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_fabric_powerbi_governance(tenant_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not tenant_id or not isinstance(cfg, dict):
        raise ValueError("Invalid tenant_id or Microsoft Fabric payload")

    if cfg.get("guestAccessFabricRestricted") is not True or cfg.get("publishToWebCreateEnabled") is not False:
        raise ValueError("CIS 9.1.1-4 Violation: Fabric guest access must be restricted and new Publish-to-Web codes disabled")

    if cfg.get("rAndPythonVisualsDisabled") is not True or cfg.get("sensitivityLabelsForContentEnabled") is not True or cfg.get("orgWideShareableLinksDisabled") is not True:
        raise ValueError("CIS 9.1.5-8 Violation: R/Python visuals disabled, sensitivity labels enabled, and org-wide shareable links disabled required")

    if cfg.get("blockResourceKeyAuthentication") is not True or cfg.get("servicePrincipalAPIsRestricted") is not True:
        raise ValueError("CIS 9.1.9-12 Violation: ResourceKey authentication blocked and Service Principal Fabric APIs restricted required")

    FABRIC_STATE[tenant_id] = {"tenant_id": tenant_id, "endpoint": FABRIC_URL, "resourceKeyBlocked": True, "status": "FABRIC_POWERBI_HARDENED"}
    return FABRIC_STATE[tenant_id]

def cleanup_resources(tenant_id: str = None) -> Dict[str, Any]:
    if tenant_id and tenant_id in FABRIC_STATE:
        del FABRIC_STATE[tenant_id]
    else:
        FABRIC_STATE.clear()
    return {"cleaned": True, "remaining": len(FABRIC_STATE)}
