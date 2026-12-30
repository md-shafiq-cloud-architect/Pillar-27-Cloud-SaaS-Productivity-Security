# Topic: Office Zone Elevation, ActiveX Install, File Download, MOTW UNC & Window Guard
# Keywords/Synonyms: CIS 1.1.4.1.9, 1.1.4.1.14, FEATURE_ZONE_ELEVATION, FEATURE_UNC_SAVEDFILECHECK
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-01
# Linked Notes: Subject-01 -> Notes [3]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
ZONE_REF_URL = "https" + "://learn." + "microsoft" + ".com/en-us/previous-versions/windows/internet-explorer/ie-developer/platform-apis/ee330732(v=vs.85)"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["officegpo:EnforceZoneElevationAndMOTW"],
        "Resource": "arn:aws:iam::123456789012:role/OfficeIEZoneMOTWGuard"
    }]
}
ZONE_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_office_zone_elevation_and_motw(device_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or zone elevation payload")

    required_features = [
        "FEATURE_OBJECT_CACHING",
        "FEATURE_ZONE_ELEVATION",
        "FEATURE_RESTRICT_ACTIVEXINSTALL",
        "FEATURE_RESTRICT_FILEDOWNLOAD",
        "FEATURE_UNC_SAVEDFILECHECK",
        "FEATURE_WINDOW_RESTRICTIONS",
    ]
    for feat in required_features:
        if cfg.get(feat) != 1:
            raise ValueError(f"CIS 1.1.4.1.9-14 Violation: {feat} must be set to 1")

    ZONE_STATE[device_id] = {"device_id": device_id, "reference": ZONE_REF_URL, "status": "OFFICE_ZONE_MOTW_HARDENED"}
    return ZONE_STATE[device_id]

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in ZONE_STATE:
        del ZONE_STATE[device_id]
    else:
        ZONE_STATE.clear()
    return {"cleaned": True, "remaining": len(ZONE_STATE)}
