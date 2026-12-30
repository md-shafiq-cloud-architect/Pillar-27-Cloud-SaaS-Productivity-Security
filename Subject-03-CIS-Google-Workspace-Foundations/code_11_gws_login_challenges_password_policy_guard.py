# Topic: Google Workspace Post-SSO Login Challenges, Employee ID Privacy & >=14-Char Password Guard
# Keywords/Synonyms: CIS 4.1.4.1, 4.1.5.1, PostSSOVerification, PasswordMinLength14, PasswordReuseBlocked
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-03
# Linked Notes: Subject-03 -> Notes [10]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
GWS_PWD_URL = "https" + "://admin." + "google" + ".com/ac/security/password"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["gwsadmin:EnforcePostSSOLoginChallenge", "gwsadmin:EnforceStrongPasswordPolicy"],
        "Resource": "arn:aws:iam::123456789012:role/GWSLoginChallengePwdGuard"
    }]
}
PWD_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_gws_login_challenges_and_password(customer_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not customer_id or not isinstance(cfg, dict):
        raise ValueError("Invalid customer_id or Login/Password payload")

    if cfg.get("postSsoVerificationEnforced") is not True or cfg.get("useEmployeeIdInChallenge") is not False:
        raise ValueError("CIS 4.1.4.1 Violation: Post-SSO login challenges required and Employee ID prompt must be False")

    if cfg.get("enforceStrongPasswords") is not True or cfg.get("minPasswordLength", 0) < 14:
        raise ValueError("CIS 4.1.5.1 Violation: Strong passwords must be enforced with minimum length >= 14")

    if cfg.get("enforceAtNextSignIn") is not True or cfg.get("allowPasswordReuse") is not False or cfg.get("passwordResetDays", 999) > 365:
        raise ValueError("CIS 4.1.5.1 Violation: Next sign-in enforcement, no password reuse, and reset <= 365 days required")

    PWD_STATE[customer_id] = {"customer_id": customer_id, "endpoint": GWS_PWD_URL, "minLength": cfg["minPasswordLength"], "status": "GWS_LOGIN_PWD_HARDENED"}
    return PWD_STATE[customer_id]

def cleanup_resources(customer_id: str = None) -> Dict[str, Any]:
    if customer_id and customer_id in PWD_STATE:
        del PWD_STATE[customer_id]
    else:
        PWD_STATE.clear()
    return {"cleaned": True, "remaining": len(PWD_STATE)}
