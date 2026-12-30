# Topic: Office Proxy Basic Auth, VBA Typelib, OFBA, AES-256 Encryption & AMSI Scan Guard
# Keywords/Synonyms: CIS 2.3.27.5, 2.3.27.18, basicauthproxybehavior, macroruntimescanscope=2, AES256
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-01
# Linked Notes: Subject-01 -> Notes [12, 13]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
CRYPTO_URL = "https" + "://learn." + "microsoft" + ".com/en-us/deployoffice/security/cryptography-and-encryption-in-office"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["officegpo:EnforceAES256Encryption", "officegpo:EnforceAMSIRuntimeScan"],
        "Resource": "arn:aws:iam::123456789012:role/OfficeCryptoAMSIGuard"
    }]
}
CRYPTO_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_office_crypto_vba_and_amsi(device_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or Office Crypto/AMSI payload")

    if cfg.get("allowuserlocations") != 0 or cfg.get("basicauthproxybehavior") != 0 or cfg.get("fbabehavior") != 1:
        raise ValueError("CIS 2.3.27.3.4-8 Violation: User locations=0, Proxy Basic Auth=0, and OFBA blocked=1 required")

    if cfg.get("allowloadintranetreferences") != 0 or cfg.get("automationsecurity") != 3 or cfg.get("disableextlibrefchecksecurity") != 0:
        raise ValueError("CIS 2.3.27.6-9 Violation: VBA intranet typelib=0, automation macros=3, and library checks=0 required")

    if cfg.get("compatibleencryption") != 1 or "AES 256,256" not in str(cfg.get("openxmlencryption", "")):
        raise ValueError("CIS 2.3.27.12-14 Violation: IRM CBC mode (=1) and AES-256 encryption required")

    if cfg.get("macroruntimescanscope") != 2 or cfg.get("openxmlencryptproperty") != 1 or cfg.get("drmencryptproperty") != 1:
        raise ValueError("CIS 2.3.27.16-18 Violation: AMSI scan all documents (=2) and metadata encryption (=1) required")

    CRYPTO_STATE[device_id] = {"device_id": device_id, "reference": CRYPTO_URL, "status": "OFFICE_AES256_AMSI_HARDENED"}
    return CRYPTO_STATE[device_id]

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in CRYPTO_STATE:
        del CRYPTO_STATE[device_id]
    else:
        CRYPTO_STATE.clear()
    return {"cleaned": True, "remaining": len(CRYPTO_STATE)}
