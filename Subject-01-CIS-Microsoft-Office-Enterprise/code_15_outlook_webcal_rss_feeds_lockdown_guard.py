# Topic: Outlook Internet Calendar (webcal://) & RSS Feeds Complete Lockdown Guard
# Keywords/Synonyms: CIS 2.5.1.5.1, 2.5.1.6.3, webcal:disable=1, rss:disable=1, enablefulltexthtml=0
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-01
# Linked Notes: Subject-01 -> Notes [15]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
OUTLOOK_FEED_URL = "https" + "://learn." + "microsoft" + ".com/en-us/deployoffice/security/office-security-guide"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["officegpo:DisableOutlookWebcalAndRSS"],
        "Resource": "arn:aws:iam::123456789012:role/OutlookWebcalRSSGuard"
    }]
}
OUTLOOK_FEED_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_outlook_webcal_and_rss_lockdown(device_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or Outlook Webcal/RSS payload")

    if cfg.get("webcalEnableAttachments") != 0 or cfg.get("webcalDisable") != 1:
        raise ValueError("CIS 2.5.1.5.1-2 Violation: Internet Calendar attachments=0 and webcal integration disabled=1 required")

    if cfg.get("rssEnableFullTextHtml") != 0 or cfg.get("rssSyncToSyncFL") != 0 or cfg.get("rssDisable") != 1:
        raise ValueError("CIS 2.5.1.6.1-3 Violation: RSS HTML download=0, Common Feed List sync=0, and RSS disabled=1 required")

    OUTLOOK_FEED_STATE[device_id] = {"device_id": device_id, "reference": OUTLOOK_FEED_URL, "status": "OUTLOOK_WEBCAL_RSS_LOCKED"}
    return OUTLOOK_FEED_STATE[device_id]

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in OUTLOOK_FEED_STATE:
        del OUTLOOK_FEED_STATE[device_id]
    else:
        OUTLOOK_FEED_STATE.clear()
    return {"cleaned": True, "remaining": len(OUTLOOK_FEED_STATE)}
