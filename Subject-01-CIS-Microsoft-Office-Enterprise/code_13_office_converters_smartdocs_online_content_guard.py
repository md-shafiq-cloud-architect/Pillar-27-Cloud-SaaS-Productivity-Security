# Topic: Office Pre-Release Converters, Smart Documents, Conversion Service & Online Content Guard
# Keywords/Synonyms: CIS 2.3.23.1, 2.3.38.1.1, neverloadmanifests, useconversionservice=0, useonlinecontent=0
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-01
# Linked Notes: Subject-01 -> Notes [11, 14]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
CONVERTER_URL = "https" + "://learn." + "microsoft" + ".com/en-us/deployoffice/security/office-security-guide"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["officegpo:BlockBetaConvertersAndSmartDocs"],
        "Resource": "arn:aws:iam::123456789012:role/OfficeConverterSmartDocGuard"
    }]
}
CONV_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_office_converters_and_online_content(device_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or Converter/SmartDoc payload")

    if cfg.get("excel12betafilesfromconverters") != 1 or cfg.get("powerpoint12betafilesfromconverters") != 1:
        raise ValueError("CIS 2.3.23.1-2 Violation: Pre-release Excel and PowerPoint converters must be blocked (=1)")

    if cfg.get("neverloadmanifests") != 1 or cfg.get("useconversionservice") != 0 or cfg.get("useonlinecontent") != 0:
        raise ValueError("CIS 2.3.32.1-2.3.36.2.1 Violation: Smart Doc manifests=1, Conversion service=0, and Online content=0 required")

    if cfg.get("opendocumentsreadwritewhilebrowsing") != 0 or cfg.get("ptwoptin") != 0:
        raise ValueError("CIS 2.3.37.3.1-2.3.38.1.1 Violation: Read-only web browsing (=0) and Proofing telemetry off (=0) required")

    CONV_STATE[device_id] = {"device_id": device_id, "reference": CONVERTER_URL, "status": "OFFICE_CONVERTER_SMARTDOC_LOCKED"}
    return CONV_STATE[device_id]

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in CONV_STATE:
        del CONV_STATE[device_id]
    else:
        CONV_STATE.clear()
    return {"cleaned": True, "remaining": len(CONV_STATE)}
