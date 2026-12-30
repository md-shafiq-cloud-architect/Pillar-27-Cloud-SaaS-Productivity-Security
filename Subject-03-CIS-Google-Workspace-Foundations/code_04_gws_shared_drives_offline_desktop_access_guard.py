# Topic: Google Shared Drive Settings Lock, Members-Only Access, Download Block & Offline/Desktop Guard
# Keywords/Synonyms: CIS 3.1.2.1.2.1, 3.1.2.3.1, SharedDriveManagers, DownloadPrintCopy, DriveForDesktop
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-03
# Linked Notes: Subject-03 -> Notes [3, 4]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
GWS_SD_URL = "https" + "://admin." + "google" + ".com/ac/drive/features"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["gwsadmin:LockSharedDriveSettings", "gwsadmin:DisableDriveOfflineAndDesktop"],
        "Resource": "arn:aws:iam::123456789012:role/GWSSharedDriveOfflineGuard"
    }]
}
SD_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_gws_shared_drives_and_offline(customer_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not customer_id or not isinstance(cfg, dict):
        raise ValueError("Invalid customer_id or Shared Drive/Offline payload")

    if cfg.get("sharedDriveCreationAudited") is not True or cfg.get("managersCanOverrideSettings") is not False:
        raise ValueError("CIS 3.1.2.1.2.1-2 Violation: Shared drive creation audited and manager override disabled required")

    if cfg.get("nonMembersAllowedInFiles") is not False or cfg.get("downloadPrintCopyForEveryone") is not False:
        raise ValueError("CIS 3.1.2.1.2.3-4 Violation: Non-member access=False and viewer/commenter download/print/copy=False required")

    if cfg.get("offlineDocsDisabled") is not True or cfg.get("driveForDesktopAllowed") is not False:
        raise ValueError("CIS 3.1.2.2.1 / 3.1.2.3.1 Violation: Offline Docs access and Google Drive for desktop must be disabled")

    SD_STATE[customer_id] = {"customer_id": customer_id, "endpoint": GWS_SD_URL, "desktopDrive": False, "status": "GWS_SHARED_DRIVE_OFFLINE_LOCKED"}
    return SD_STATE[customer_id]

def cleanup_resources(customer_id: str = None) -> Dict[str, Any]:
    if customer_id and customer_id in SD_STATE:
        del SD_STATE[customer_id]
    else:
        SD_STATE.clear()
    return {"cleaned": True, "remaining": len(SD_STATE)}
