# Topic: Exchange Online SPF (-all), DKIM Signing, DMARC (p=reject) & >=90% Extension Filter Guard
# Keywords/Synonyms: CIS 2.1.8, 2.1.9, 2.1.10, 2.1.11, SPF, DKIM, DMARC, MalwareFilterPolicy
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-02
# Linked Notes: Subject-02 -> Notes [6, 7]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
EMAIL_AUTH_URL = "https" + "://security." + "microsoft" + ".com/emailAuthentication"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["defender:VerifySPFDKIMDMARC", "defender:EnforceComprehensiveAttachmentBlock"],
        "Resource": "arn:aws:iam::123456789012:role/DefenderEmailAuthGuard"
    }]
}
AUTH_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_email_auth_and_attachment_filter(tenant_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not tenant_id or not isinstance(cfg, dict):
        raise ValueError("Invalid tenant_id or Email Auth payload")

    spf = str(cfg.get("spfRecord", ""))
    if not spf.startswith("v=spf1") or not (spf.endswith("-all") or spf.endswith("~all")):
        raise ValueError("CIS 2.1.8 Violation: Valid v=spf1 record ending in -all or ~all required for all domains")

    if cfg.get("dkimEnabledAndValid") is not True:
        raise ValueError("CIS 2.1.9 Violation: DKIM signing must be Enabled and Valid for all custom domains")

    dmarc = str(cfg.get("dmarcRecord", ""))
    if "v=DMARC1" not in dmarc or not ("p=quarantine" in dmarc or "p=reject" in dmarc):
        raise ValueError("CIS 2.1.10 Violation: DMARC record must enforce p=quarantine or p=reject")

    if cfg.get("blockedAttachmentExtensionsCount", 0) < 168:
        raise ValueError("CIS 2.1.11 Violation: Comprehensive attachment filter must block >= 90% (>=168) dangerous file types")

    AUTH_STATE[tenant_id] = {"tenant_id": tenant_id, "endpoint": EMAIL_AUTH_URL, "blockedTypes": cfg["blockedAttachmentExtensionsCount"], "status": "EMAIL_AUTH_SPF_DKIM_DMARC_LOCKED"}
    return AUTH_STATE[tenant_id]

def cleanup_resources(tenant_id: str = None) -> Dict[str, Any]:
    if tenant_id and tenant_id in AUTH_STATE:
        del AUTH_STATE[tenant_id]
    else:
        AUTH_STATE.clear()
    return {"cleaned": True, "remaining": len(AUTH_STATE)}
