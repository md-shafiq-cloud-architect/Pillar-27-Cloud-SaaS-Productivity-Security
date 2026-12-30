# Topic: Defender Safe Links, Safe Attachments, SPO/Teams ATP, Outbound Spam & Anti-Phishing Guard
# Keywords/Synonyms: CIS 2.1.1, 2.1.7, EnableSafeLinksForOffice, AdminOnlyAccessPolicy, PhishThresholdLevel
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-02
# Linked Notes: Subject-02 -> Notes [5, 6]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
DEFENDER_URL = "https" + "://security." + "microsoft" + ".com/threatpolicy"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["defender:EnforceSafeLinksAndAttachments", "defender:ConfigureAntiPhishing"],
        "Resource": "arn:aws:iam::123456789012:role/DefenderSafeLinksPhishGuard"
    }]
}
MDO_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_defender_safelinks_and_antiphish(tenant_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not tenant_id or not isinstance(cfg, dict):
        raise ValueError("Invalid tenant_id or Defender Threat Policy payload")

    if cfg.get("safeLinksEnabledAllApps") is not True or cfg.get("safeLinksAllowClickThrough") is not False:
        raise ValueError("CIS 2.1.1 Violation: Safe Links must be enabled for Email/Teams/Office with click-through blocked")

    if cfg.get("commonAttachmentFilterEnabled") is not True or cfg.get("internalMalwareAdminNotify") is not True:
        raise ValueError("CIS 2.1.2-3 Violation: Common attachment filter and internal malware admin alerts required")

    if cfg.get("safeAttachmentsAction") != "Block" or cfg.get("enableATPForSPOTeamsODB") is not True or cfg.get("allowSafeDocsOpen") is not False:
        raise ValueError("CIS 2.1.4-5 Violation: Safe Attachments Block and SPO/Teams ATP with SafeDocs lock required")

    if cfg.get("notifyOutboundSpam") is not True or cfg.get("phishThresholdLevel", 0) < 3 or cfg.get("honorDmarcPolicy") is not True:
        raise ValueError("CIS 2.1.6-7 Violation: Outbound spam admin notify and Anti-Phishing threshold >= 3 with DMARC required")

    MDO_STATE[tenant_id] = {"tenant_id": tenant_id, "endpoint": DEFENDER_URL, "phishLevel": cfg["phishThresholdLevel"], "status": "DEFENDER_MDO_HARDENED"}
    return MDO_STATE[tenant_id]

def cleanup_resources(tenant_id: str = None) -> Dict[str, Any]:
    if tenant_id and tenant_id in MDO_STATE:
        del MDO_STATE[tenant_id]
    else:
        MDO_STATE.clear()
    return {"cleaned": True, "remaining": len(MDO_STATE)}
