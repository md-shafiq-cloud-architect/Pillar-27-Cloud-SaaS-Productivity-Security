# Topic: Google Chat External/Internal File Sharing, Domain Allowlist, Spaces, Apps & Webhooks Guard
# Keywords/Synonyms: CIS 3.1.4.1.1, 3.1.4.4.2, ChatNoFiles, ExternalSpacesAllowlist, DisableIncomingWebhooks
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-03
# Linked Notes: Subject-03 -> Notes [7, 8]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
GWS_CHAT_URL = "https" + "://admin." + "google" + ".com/ac/chat"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["gwsadmin:LockChatFileSharing", "gwsadmin:DisableChatAppsAndWebhooks"],
        "Resource": "arn:aws:iam::123456789012:role/GWSChatWebhooksGuard"
    }]
}
CHAT_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_gws_chat_security(customer_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not customer_id or not isinstance(cfg, dict):
        raise ValueError("Invalid customer_id or Google Chat payload")

    if cfg.get("externalChatFiles") != "No files" or cfg.get("internalChatFiles") != "No files":
        raise ValueError("CIS 3.1.4.1.1-2 Violation: External and internal Google Chat file sharing must be set to No files")

    if cfg.get("externalChatAllowlistedOnly") is not True or cfg.get("externalSpacesAllowlistedOnly") is not True:
        raise ValueError("CIS 3.1.4.2.1 / 3.1.4.3.1 Violation: External chat and spaces must be restricted to allowlisted domains")

    if cfg.get("allowInstallChatApps") is not False or cfg.get("allowIncomingWebhooks") is not False:
        raise ValueError("CIS 3.1.4.4.1-2 Violation: Installing Chat apps and incoming webhooks must be OFF (False)")

    CHAT_STATE[customer_id] = {"customer_id": customer_id, "endpoint": GWS_CHAT_URL, "webhooksDisabled": True, "status": "GWS_CHAT_HARDENED"}
    return CHAT_STATE[customer_id]

def cleanup_resources(customer_id: str = None) -> Dict[str, Any]:
    if customer_id and customer_id in CHAT_STATE:
        del CHAT_STATE[customer_id]
    else:
        CHAT_STATE.clear()
    return {"cleaned": True, "remaining": len(CHAT_STATE)}
