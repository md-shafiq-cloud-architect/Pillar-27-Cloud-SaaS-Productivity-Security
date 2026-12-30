# Topic: Gmail POP/IMAP Block, Auto-Forwarding Off, Outbound Gateways, Pre-Delivery Scan & TLS Guard
# Keywords/Synonyms: CIS 3.1.3.5.1, 3.1.3.7.2, DisablePOPIMAP, AutoForwardingOff, ComprehensiveMailStorage, SecureTLS
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-03
# Linked Notes: Subject-03 -> Notes [6, 7]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
GWS_COMP_URL = "https" + "://admin." + "google" + ".com/ac/apps/gmail/compliance"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["gwsadmin:DisablePOPIMAPAndForwarding", "gwsadmin:EnforceGmailTLSCompliance"],
        "Resource": "arn:aws:iam::123456789012:role/GWSGmailAccessTLSGuard"
    }]
}
ACCESS_TLS_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_gws_gmail_access_and_tls(customer_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not customer_id or not isinstance(cfg, dict):
        raise ValueError("Invalid customer_id or Gmail Access/TLS payload")

    if cfg.get("popImapEnabled") is not False or cfg.get("autoForwardingAllowed") is not False or cfg.get("perUserOutboundGateways") is not False:
        raise ValueError("CIS 3.1.3.5.1-3 Violation: POP/IMAP, automatic forwarding, and per-user outbound gateways must be False")

    if cfg.get("externalRecipientWarnings") is not True or cfg.get("enhancedPreDeliveryScanning") is not True or cfg.get("bypassInternalSpamFilters") is not False:
        raise ValueError("CIS 3.1.3.5.4 / 3.1.3.6.1-2 Violation: External warnings=True, pre-delivery scan=True, internal spam bypass=False required")

    if cfg.get("comprehensiveMailStorage") is not True or cfg.get("inboundTlsRequired") is not True or cfg.get("outboundTlsRequired") is not True:
        raise ValueError("CIS 3.1.3.7.1-2 Violation: Comprehensive mail storage and Inbound/Outbound TLS compliance required")

    ACCESS_TLS_STATE[customer_id] = {"customer_id": customer_id, "endpoint": GWS_COMP_URL, "tlsEnforced": True, "status": "GWS_GMAIL_ACCESS_TLS_LOCKED"}
    return ACCESS_TLS_STATE[customer_id]

def cleanup_resources(customer_id: str = None) -> Dict[str, Any]:
    if customer_id and customer_id in ACCESS_TLS_STATE:
        del ACCESS_TLS_STATE[customer_id]
    else:
        ACCESS_TLS_STATE.clear()
    return {"cleaned": True, "remaining": len(ACCESS_TLS_STATE)}
