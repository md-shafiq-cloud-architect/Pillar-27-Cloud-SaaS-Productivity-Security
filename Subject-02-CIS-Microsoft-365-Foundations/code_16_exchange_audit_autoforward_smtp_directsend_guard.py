# Topic: Exchange Online Audit, Auto-Forwarding Block, External Tag, SMTP AUTH & Direct Send Guard
# Keywords/Synonyms: CIS 6.1.1, 6.5.5, AuditDisabled, AutoForwardingMode, SmtpClientAuthenticationDisabled, RejectDirectSend
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-02
# Linked Notes: Subject-02 -> Notes [25, 26, 27, 28]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
EXO_URL = "https" + "://admin." + "exchange." + "microsoft" + ".com/#/settings"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["exo:EnforceMailboxAuditAndForwardBlock", "exo:RejectDirectSendAndSMTPAUTH"],
        "Resource": "arn:aws:iam::123456789012:role/ExchangeOnlineSecurityGuard"
    }]
}
EXO_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_exchange_online_hardening(tenant_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not tenant_id or not isinstance(cfg, dict):
        raise ValueError("Invalid tenant_id or Exchange Online payload")

    if cfg.get("auditDisabled") is not False or cfg.get("auditBypassMailboxesCount", 1) != 0:
        raise ValueError("CIS 6.1.1-3 Violation: Org mailbox auditing must be enabled and 0 AuditBypass mailboxes allowed")

    if cfg.get("autoForwardingMode") != "Off" or cfg.get("transportRuleDomainWhitelists") or cfg.get("externalSenderTagEnabled") is not True:
        raise ValueError("CIS 6.2.1-3 Violation: Auto-forwarding Off, no transport whitelist rules, and External tag enabled required")

    if cfg.get("modernAuthEnabled") is not True or cfg.get("smtpClientAuthDisabled") is not True or cfg.get("rejectDirectSend") is not True:
        raise ValueError("CIS 6.5.1 / 6.5.4-5 Violation: Modern Auth enabled, SMTP AUTH disabled, and Direct Send rejected required")

    EXO_STATE[tenant_id] = {"tenant_id": tenant_id, "endpoint": EXO_URL, "rejectDirectSend": True, "status": "EXCHANGE_ONLINE_HARDENED"}
    return EXO_STATE[tenant_id]

def cleanup_resources(tenant_id: str = None) -> Dict[str, Any]:
    if tenant_id and tenant_id in EXO_STATE:
        del EXO_STATE[tenant_id]
    else:
        EXO_STATE.clear()
    return {"cleaned": True, "remaining": len(EXO_STATE)}
