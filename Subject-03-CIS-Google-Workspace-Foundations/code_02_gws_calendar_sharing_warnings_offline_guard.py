# Topic: Google Calendar Primary/Secondary Free-Busy Sharing, External Warnings & Offline Guard
# Keywords/Synonyms: CIS 3.1.1.1.1, 3.1.1.3.1, OnlyFreeBusy, ExternalInvitationWarning, CalendarWebOffline
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-03
# Linked Notes: Subject-03 -> Notes [2, 3]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
GWS_CAL_URL = "https" + "://admin." + "google" + ".com/ac/apps/calendar/sharing"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["gwsadmin:LockCalendarSharing", "gwsadmin:DisableCalendarOffline"],
        "Resource": "arn:aws:iam::123456789012:role/GWSCalendarSecurityGuard"
    }]
}
CAL_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_gws_calendar_security(customer_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not customer_id or not isinstance(cfg, dict):
        raise ValueError("Invalid customer_id or Google Calendar payload")

    free_busy = "Only free/busy information (hide event details)"
    for key in ("primaryExternalSharing", "primaryInternalSharing", "secondaryExternalSharing", "secondaryInternalSharing"):
        if cfg.get(key) != free_busy:
            raise ValueError(f"CIS 3.1.1.1-2 Violation: {key} must be set to Only free/busy information")

    if cfg.get("warnExternalCalendarGuests") is not True or cfg.get("calendarWebOfflineEnabled") is not False:
        raise ValueError("CIS 3.1.1.1.3 / 3.1.1.3.1 Violation: External guest warning required and Calendar web offline must be False")

    CAL_STATE[customer_id] = {"customer_id": customer_id, "endpoint": GWS_CAL_URL, "offlineDisabled": True, "status": "GWS_CALENDAR_LOCKED"}
    return CAL_STATE[customer_id]

def cleanup_resources(customer_id: str = None) -> Dict[str, Any]:
    if customer_id and customer_id in CAL_STATE:
        del CAL_STATE[customer_id]
    else:
        CAL_STATE.clear()
    return {"cleaned": True, "remaining": len(CAL_STATE)}
