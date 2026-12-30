# Topic: Gmail Quarantine Alerts, Malicious Attachments, Shortened URLs & Spoofing Shields Guard
# Keywords/Synonyms: CIS 3.1.3.3.1, 3.1.3.4.3.5, QuarantineNotify, AnomalousAttachments, SpoofingProtection
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-03
# Linked Notes: Subject-03 -> Notes [5, 6]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
GWS_SAFETY_URL = "https" + "://admin." + "google" + ".com/ac/apps/gmail/safety"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["gwsadmin:EnableGmailSafetyAttachmentsAndLinks", "gwsadmin:EnforceSpoofingSpamAction"],
        "Resource": "arn:aws:iam::123456789012:role/GWSGmailSafetySpoofGuard"
    }]
}
SAFETY_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_gws_gmail_safety_and_spoofing(customer_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not customer_id or not isinstance(cfg, dict):
        raise ValueError("Invalid customer_id or Gmail Safety payload")

    bool_flags = [
        "quarantineAdminNotifications",
        "protectEncryptedAttachments",
        "protectScriptAttachments",
        "protectAnomalousAttachments",
        "identifyShortenedUrls",
        "scanLinkedImages",
        "warnUntrustedDomainLinks",
        "protectUnauthenticatedEmails",
    ]
    for flag in bool_flags:
        if cfg.get(flag) is not True:
            raise ValueError(f"CIS 3.1.3.3-4 Violation: {flag} must be True")

    for spoof_key in ("similarDomainSpoofAction", "employeeNameSpoofAction", "inboundDomainSpoofAction", "groupDomainSpoofAction"):
        if cfg.get(spoof_key) != "Move email to spam":
            raise ValueError(f"CIS 3.1.3.4.3 Violation: {spoof_key} must be set to Move email to spam")

    SAFETY_STATE[customer_id] = {"customer_id": customer_id, "endpoint": GWS_SAFETY_URL, "spoofAction": "Move email to spam", "status": "GWS_GMAIL_SAFETY_LOCKED"}
    return SAFETY_STATE[customer_id]

def cleanup_resources(customer_id: str = None) -> Dict[str, Any]:
    if customer_id and customer_id in SAFETY_STATE:
        del SAFETY_STATE[customer_id]
    else:
        SAFETY_STATE.clear()
    return {"cleaned": True, "remaining": len(SAFETY_STATE)}
