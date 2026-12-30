# Topic: Google Meet Organizational Unit (OU) Recording, Livestreaming & Screen Share Guard
# Keywords/Synonyms: CIS 3.1.5, GoogleMeet, OrganizationalUnits, MeetRecording, ExternalJoinRestriction
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-03
# Linked Notes: Subject-03 -> Notes [8]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
GWS_MEET_URL = "https" + "://admin." + "google" + ".com/ac/apps/meet"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["gwsadmin:EnforceMeetOUPolicies"],
        "Resource": "arn:aws:iam::123456789012:role/GWSMeetOUGovernanceGuard"
    }]
}
MEET_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_gws_meet_ou_governance(customer_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not customer_id or not isinstance(cfg, dict):
        raise ValueError("Invalid customer_id or Google Meet OU payload")

    if cfg.get("ouScopedPoliciesConfigured") is not True or cfg.get("defaultMeetRecordingAllowed") is not False:
        raise ValueError("CIS 3.1.5 Violation: OU-scoped Meet policies required and default recording must be False")

    if cfg.get("publicLivestreamingAllowed") is not False or cfg.get("unverifiedExternalJoinAllowed") is not False:
        raise ValueError("CIS 3.1.5 Violation: Public Meet livestreaming and unverified external joins must be False")

    MEET_STATE[customer_id] = {"customer_id": customer_id, "endpoint": GWS_MEET_URL, "ouScoped": True, "status": "GWS_MEET_OU_HARDENED"}
    return MEET_STATE[customer_id]

def cleanup_resources(customer_id: str = None) -> Dict[str, Any]:
    if customer_id and customer_id in MEET_STATE:
        del MEET_STATE[customer_id]
    else:
        MEET_STATE.clear()
    return {"cleaned": True, "remaining": len(MEET_STATE)}
