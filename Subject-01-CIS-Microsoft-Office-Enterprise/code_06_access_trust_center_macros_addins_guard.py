# Topic: Microsoft Access Trust Center, Internet Macros, Signed Add-ins & Format Guard
# Keywords/Synonyms: CIS 2.1.1.3.2.1.1, 2.1.5.1, blockcontentexecutionfrominternet, requireaddinsig
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-01
# Linked Notes: Subject-01 -> Notes [4, 5]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
ACCESS_URL = "https" + "://learn." + "microsoft" + ".com/en-us/deployoffice/compat/office-file-format-reference"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["officegpo:EnforceAccessTrustCenter"],
        "Resource": "arn:aws:iam::123456789012:role/AccessTrustCenterGuard"
    }]
}
ACCESS_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_access_trust_center_hardening(device_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or Access Trust Center payload")

    if cfg.get("allownetworklocations") != 0 or cfg.get("alllocationsdisabled") != 1:
        raise ValueError("CIS 2.1.1.3.2.1.1-2 Violation: Network trusted locations=0 and all locations disabled=1 required")

    if cfg.get("blockcontentexecutionfrominternet") != 1 or cfg.get("notbpromptunsignedaddin") != 1 or cfg.get("requireaddinsig") != 1:
        raise ValueError("CIS 2.1.1.3.2.2-4 Violation: Internet macros blocked and signed add-ins required")

    if cfg.get("donotunderlinehyperlinks") != 0 or cfg.get("defaultFileFormat") != 12 or cfg.get("noconvertdialog") != 0 or cfg.get("modaltrustdecisiononly") != 0:
        raise ValueError("CIS 2.1.1.4.1.1-2.1.5.1 Violation: Access 2007 format (=12), prompt convert, and non-modal trust required")

    ACCESS_STATE[device_id] = {"device_id": device_id, "reference": ACCESS_URL, "status": "ACCESS_TRUST_CENTER_LOCKED"}
    return ACCESS_STATE[device_id]

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in ACCESS_STATE:
        del ACCESS_STATE[device_id]
    else:
        ACCESS_STATE.clear()
    return {"cleaned": True, "remaining": len(ACCESS_STATE)}
