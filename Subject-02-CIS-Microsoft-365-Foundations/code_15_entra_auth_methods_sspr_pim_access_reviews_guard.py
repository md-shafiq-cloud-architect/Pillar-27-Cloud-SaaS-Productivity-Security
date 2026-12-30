# Topic: Entra MFA Fatigue Defense, Weak Auth Block, Lockout <=10, SSPR Admin Block & PIM Guard
# Keywords/Synonyms: CIS 5.2.3.1, 5.3.5, MFAFatigue, LockoutThreshold, allowedToUseSSPR, PIMApproval
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-02
# Linked Notes: Subject-02 -> Notes [22, 23, 24, 25]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
ENTRA_PIM_URL = "https" + "://entra." + "microsoft" + ".com/#view/Microsoft_Azure_PIMCommon/CommonMenuBlade/~/quickStart"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["entra:EnforceAuthMethodsAndLockout", "entra:EnforcePIMApprovalAndReviews"],
        "Resource": "arn:aws:iam::123456789012:role/EntraAuthPIMReviewsGuard"
    }]
}
PIM_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_entra_auth_methods_and_pim(tenant_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not tenant_id or not isinstance(cfg, dict):
        raise ValueError("Invalid tenant_id or Entra Auth/PIM payload")

    if cfg.get("authenticatorAppAndGeoShown") is not True or cfg.get("smsVoiceEmailOtpDisabled") is not True or cfg.get("authenticatorLiteDisabled") is not True:
        raise ValueError("CIS 5.2.3.1 / 5.2.3.5-10 Violation: MFA fatigue context required; SMS, Voice, Email OTP, and Authenticator Lite disabled")

    if cfg.get("lockoutThreshold", 99) > 10 or cfg.get("lockoutDurationSeconds", 0) < 60 or cfg.get("adminSsprDisabled") is not True:
        raise ValueError("CIS 5.2.3.8-9 / 5.2.4.6 Violation: Lockout <= 10, duration >= 60s, and admin SSPR disabled required")

    if cfg.get("pimActivationApprovalRequired") is not True or cfg.get("monthlyAccessReviewsConfigured") is not True:
        raise ValueError("CIS 5.3.1-5 Violation: PIM approval for Global/PrivRole Admins and monthly Access Reviews required")

    PIM_STATE[tenant_id] = {"tenant_id": tenant_id, "endpoint": ENTRA_PIM_URL, "pimApproval": True, "status": "ENTRA_AUTH_PIM_HARDENED"}
    return PIM_STATE[tenant_id]

def cleanup_resources(tenant_id: str = None) -> Dict[str, Any]:
    if tenant_id and tenant_id in PIM_STATE:
        del PIM_STATE[tenant_id]
    else:
        PIM_STATE.clear()
    return {"cleaned": True, "remaining": len(PIM_STATE)}
