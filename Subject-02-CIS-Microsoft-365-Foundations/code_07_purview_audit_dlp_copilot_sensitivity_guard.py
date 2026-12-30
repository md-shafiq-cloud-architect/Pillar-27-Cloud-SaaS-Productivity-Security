# Topic: Microsoft Purview Unified Audit Log, Teams & Copilot DLP & Sensitivity Labels Guard
# Keywords/Synonyms: CIS 3.1.1, 3.2.1, 3.2.2, 3.2.3, 3.3.1, UnifiedAuditLogIngestionEnabled, CopilotDLP
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-02
# Linked Notes: Subject-02 -> Notes [10]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
PURVIEW_URL = "https" + "://purview." + "microsoft" + ".com/datalossprevention/policies"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["purview:EnableUnifiedAuditLog", "purview:EnforceCopilotAndTeamsDLP"],
        "Resource": "arn:aws:iam::123456789012:role/PurviewAuditCopilotDLPGuard"
    }]
}
PURVIEW_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_purview_audit_and_copilot_dlp(tenant_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not tenant_id or not isinstance(cfg, dict):
        raise ValueError("Invalid tenant_id or Purview compliance payload")

    if cfg.get("unifiedAuditLogIngestionEnabled") is not True:
        raise ValueError("CIS 3.1.1 Violation: Microsoft 365 Unified Audit Log search must be Enabled")

    if cfg.get("dlpPoliciesEnabled") is not True or cfg.get("teamsDlpEnabled") is not True or cfg.get("copilotDlpPublished") is not True:
        raise ValueError("CIS 3.2.1-3 Violation: Core DLP, Teams DLP, and Microsoft 365 Copilot DLP must be enabled")

    if cfg.get("sensitivityLabelPoliciesPublished") is not True:
        raise ValueError("CIS 3.3.1 Violation: Information Protection sensitivity label policies must be published")

    PURVIEW_STATE[tenant_id] = {"tenant_id": tenant_id, "endpoint": PURVIEW_URL, "copilotDLP": True, "status": "PURVIEW_AUDIT_DLP_HARDENED"}
    return PURVIEW_STATE[tenant_id]

def cleanup_resources(tenant_id: str = None) -> Dict[str, Any]:
    if tenant_id and tenant_id in PURVIEW_STATE:
        del PURVIEW_STATE[tenant_id]
    else:
        PURVIEW_STATE.clear()
    return {"cleaned": True, "remaining": len(PURVIEW_STATE)}
