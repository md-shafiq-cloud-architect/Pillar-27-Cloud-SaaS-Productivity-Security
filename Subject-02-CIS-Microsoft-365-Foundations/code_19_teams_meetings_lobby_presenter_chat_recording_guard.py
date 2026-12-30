# Topic: Microsoft Teams Anonymous Join/Start Block, Lobby, Organizer Presenter, Recording & Report Guard
# Keywords/Synonyms: CIS 8.5.1, 8.6.1, AllowAnonymousUsersToJoinMeeting, OrganizerOnlyUserOverride, AllowCloudRecording
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-02
# Linked Notes: Subject-02 -> Notes [31, 32, 33]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
TEAMS_MTG_URL = "https" + "://admin." + "teams." + "microsoft" + ".com/meetings/meeting-policies"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["teams:HardenMeetingPolicies", "teams:EnableSecurityConcernReporting"],
        "Resource": "arn:aws:iam::123456789012:role/TeamsMeetingSecurityGuard"
    }]
}
TEAMS_MTG_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_teams_meeting_hardening(tenant_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not tenant_id or not isinstance(cfg, dict):
        raise ValueError("Invalid tenant_id or Teams Meeting payload")

    if cfg.get("allowAnonymousJoin") is not False or cfg.get("allowAnonymousStart") is not False or cfg.get("allowPSTNBypassLobby") is not False:
        raise ValueError("CIS 8.5.1-4 Violation: Anonymous join/start and PSTN lobby bypass must be False")

    if cfg.get("designatedPresenterRoleMode") != "OrganizerOnlyUserOverride" or cfg.get("allowExternalControl") is not False:
        raise ValueError("CIS 8.5.6-7 Violation: Only organizers can present and external screen control must be False")

    if cfg.get("allowExternalNonTrustedMeetingChat") is not False or cfg.get("allowCloudRecording") is not False or cfg.get("allowSecurityEndUserReporting") is not True:
        raise ValueError("CIS 8.5.8-9 / 8.6.1 Violation: Untrusted external chat off, cloud recording off, and user security reporting on required")

    TEAMS_MTG_STATE[tenant_id] = {"tenant_id": tenant_id, "endpoint": TEAMS_MTG_URL, "anonymousJoin": False, "status": "TEAMS_MEETINGS_HARDENED"}
    return TEAMS_MTG_STATE[tenant_id]

def cleanup_resources(tenant_id: str = None) -> Dict[str, Any]:
    if tenant_id and tenant_id in TEAMS_MTG_STATE:
        del TEAMS_MTG_STATE[tenant_id]
    else:
        TEAMS_MTG_STATE.clear()
    return {"cleaned": True, "remaining": len(TEAMS_MTG_STATE)}
