# Topic: Google Workspace 2SV Enforcement, Admin Hardware Security Keys, Recovery & APP Guard
# Keywords/Synonyms: CIS 4.1.1.1, 4.1.3.1, 2StepVerification, OnlySecurityKey, AdvancedProtectionProgram
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-03
# Linked Notes: Subject-03 -> Notes [9, 10]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
GWS_2SV_URL = "https" + "://admin." + "google" + ".com/ac/security/2sv"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["gwsadmin:Enforce2SVAndSecurityKeys", "gwsadmin:ConfigureAdvancedProtection"],
        "Resource": "arn:aws:iam::123456789012:role/GWS2SVHardwareKeysAPPGuard"
    }]
}
AUTH_2SV_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_gws_2sv_and_advanced_protection(customer_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not customer_id or not isinstance(cfg, dict):
        raise ValueError("Invalid customer_id or 2SV/APP payload")

    if cfg.get("admin2svEnforced") is not True or cfg.get("allUsers2svEnforced") is not True or cfg.get("smsVoiceCodesBlocked") is not True:
        raise ValueError("CIS 4.1.1.1 / 4.1.1.3 Violation: 2SV must be enforced for admins and users with SMS/voice blocked")

    if cfg.get("adminMethod") != "Only security key" or cfg.get("allowUsersGenerateSecurityCodes") is not False:
        raise ValueError("CIS 4.1.1.2 Violation: Admins must use Only security key and security code generation disabled")

    if cfg.get("superAdminRecoveryEnabled") is not False or cfg.get("userRecoveryEnabled") is not True or cfg.get("advancedProtectionEnrollmentEnabled") is not True:
        raise ValueError("CIS 4.1.2.1-2 / 4.1.3.1 Violation: Super Admin recovery=False, User recovery=True, and APP enrollment=True required")

    AUTH_2SV_STATE[customer_id] = {"customer_id": customer_id, "endpoint": GWS_2SV_URL, "adminSecurityKey": True, "status": "GWS_2SV_APP_HARDENED"}
    return AUTH_2SV_STATE[customer_id]

def cleanup_resources(customer_id: str = None) -> Dict[str, Any]:
    if customer_id and customer_id in AUTH_2SV_STATE:
        del AUTH_2SV_STATE[customer_id]
    else:
        AUTH_2SV_STATE.clear()
    return {"cleaned": True, "remaining": len(AUTH_2SV_STATE)}
