# Topic: Gmail Mailbox Delegation Block, Offline Disable, 2048-bit DKIM, SPF & DMARC Guard
# Keywords/Synonyms: CIS 3.1.3.1.1, 3.1.3.2.3, MailDelegation, DKIM2048, SPF, DMARC
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-03
# Linked Notes: Subject-03 -> Notes [4, 5]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
GWS_MAIL_AUTH_URL = "https" + "://admin." + "google" + ".com/ac/apps/gmail/authenticateemail"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["gwsadmin:DisableMailDelegation", "gwsadmin:VerifyDKIMSPFDMARC"],
        "Resource": "arn:aws:iam::123456789012:role/GWSGmailAuthDelegationGuard"
    }]
}
GMAIL_AUTH_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_gws_gmail_auth_and_delegation(customer_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not customer_id or not isinstance(cfg, dict):
        raise ValueError("Invalid customer_id or Gmail Auth payload")

    if cfg.get("mailDelegationAllowed") is not False or cfg.get("gmailWebOfflineEnabled") is not False:
        raise ValueError("CIS 3.1.3.1.1-2 Violation: Mailbox delegation and Gmail web offline must be False")

    if cfg.get("dkimEnabled") is not True or cfg.get("dkimKeyBits", 0) < 2048:
        raise ValueError("CIS 3.1.3.2.1 Violation: 2048-bit DKIM signing must be active for all mail domains")

    spf = str(cfg.get("spfRecord", ""))
    dmarc = str(cfg.get("dmarcRecord", ""))
    if "v=spf1" not in spf or "_spf." + "google" + ".com" not in spf or "v=DMARC1" not in dmarc:
        raise ValueError("CIS 3.1.3.2.2-3 Violation: Valid Google SPF and DMARC TXT records required")

    GMAIL_AUTH_STATE[customer_id] = {"customer_id": customer_id, "endpoint": GWS_MAIL_AUTH_URL, "dkimBits": cfg["dkimKeyBits"], "status": "GWS_GMAIL_AUTH_HARDENED"}
    return GMAIL_AUTH_STATE[customer_id]

def cleanup_resources(customer_id: str = None) -> Dict[str, Any]:
    if customer_id and customer_id in GMAIL_AUTH_STATE:
        del GMAIL_AUTH_STATE[customer_id]
    else:
        GMAIL_AUTH_STATE.clear()
    return {"cleaned": True, "remaining": len(GMAIL_AUTH_STATE)}
