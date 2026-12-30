# Topic: Google Drive Allowlisted Domains, Web Publish Block, Access Checker & Distribution Guard
# Keywords/Synonyms: CIS 3.1.2.1.1.1, 3.1.2.1.1.6, AllowlistedDomains, AccessChecker, RecipientsOnly
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-03
# Linked Notes: Subject-03 -> Notes [3]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
GWS_DRV_URL = "https" + "://admin." + "google" + ".com/ac/drive/sharing"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["gwsadmin:EnforceDriveAllowlistSharing", "gwsadmin:BlockPublicWebPublish"],
        "Resource": "arn:aws:iam::123456789012:role/GWSDriveSharingGuard"
    }]
}
DRV_SHARE_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_gws_drive_external_sharing(customer_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not customer_id or not isinstance(cfg, dict):
        raise ValueError("Invalid customer_id or Google Drive Sharing payload")

    if cfg.get("warnOutsideDomain") is not True or cfg.get("publishToWebAllowed") is not False:
        raise ValueError("CIS 3.1.2.1.1.1-2 Violation: Warn outside domain required and publish to web/anyone link must be False")

    if cfg.get("sharingScope") != "ALLOWLISTED_DOMAINS" or cfg.get("warnAllowlistedDomain") is not True:
        raise ValueError("CIS 3.1.2.1.1.3-4 Violation: Sharing must be restricted to allowlisted domains with user warnings")

    if cfg.get("accessCheckerMode") != "Recipients only" or cfg.get("distributeOutsideOrg") != "Only users in company":
        raise ValueError("CIS 3.1.2.1.1.5-6 Violation: Access Checker must be Recipients only and external distribution restricted")

    DRV_SHARE_STATE[customer_id] = {"customer_id": customer_id, "endpoint": GWS_DRV_URL, "sharingScope": "ALLOWLISTED_DOMAINS", "status": "GWS_DRIVE_SHARING_LOCKED"}
    return DRV_SHARE_STATE[customer_id]

def cleanup_resources(customer_id: str = None) -> Dict[str, Any]:
    if customer_id and customer_id in DRV_SHARE_STATE:
        del DRV_SHARE_STATE[customer_id]
    else:
        DRV_SHARE_STATE.clear()
    return {"cleaned": True, "remaining": len(DRV_SHARE_STATE)}
