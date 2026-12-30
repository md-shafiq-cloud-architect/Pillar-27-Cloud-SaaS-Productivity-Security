# Topic: Outlook Exchange Kerberos Authentication, Folder Permissions Lock & RPC Encryption Guard
# Keywords/Synonyms: CIS 2.5.1.2.1, 2.5.1.2.2, 2.5.1.2.3, authenticationservice=16, enablerpcencryption=1
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-01
# Linked Notes: Subject-01 -> Notes [14, 15]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
OUTLOOK_EXCH_URL = "https" + "://learn." + "microsoft" + ".com/en-us/exchange/clients/outlook-for-windows/outlook-for-windows"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["officegpo:EnforceOutlookKerberosAndRPC"],
        "Resource": "arn:aws:iam::123456789012:role/OutlookExchangeKerberosGuard"
    }]
}
OUTLOOK_EXCH_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_outlook_kerberos_and_rpc_encryption(device_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or Outlook Exchange payload")

    if cfg.get("authenticationservice") != 16:
        raise ValueError("CIS 2.5.1.2.1 Violation: Exchange authentication must enforce Kerberos (=16), blocking NTLM")

    if cfg.get("disableeditpermissions") != 1:
        raise ValueError("CIS 2.5.1.2.2 Violation: Users must not modify mailbox folder permissions (=1)")

    if cfg.get("enablerpcencryption") != 1:
        raise ValueError("CIS 2.5.1.2.3 Violation: Outlook-Exchange RPC traffic encryption must be enabled (=1)")

    OUTLOOK_EXCH_STATE[device_id] = {"device_id": device_id, "reference": OUTLOOK_EXCH_URL, "status": "OUTLOOK_KERBEROS_RPC_HARDENED"}
    return OUTLOOK_EXCH_STATE[device_id]

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in OUTLOOK_EXCH_STATE:
        del OUTLOOK_EXCH_STATE[device_id]
    else:
        OUTLOOK_EXCH_STATE.clear()
    return {"cleaned": True, "remaining": len(OUTLOOK_EXCH_STATE)}
