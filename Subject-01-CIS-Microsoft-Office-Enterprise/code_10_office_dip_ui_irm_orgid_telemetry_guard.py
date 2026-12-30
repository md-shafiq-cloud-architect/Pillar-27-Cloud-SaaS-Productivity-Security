# Topic: Office DIP Beaconing, Custom UI Block, IRM Permissions, Org ID & Privacy Guard
# Keywords/Synonyms: CIS 2.3.8.1, 2.3.25.1.5, nocustomizeuiifembeddedindocument, signinoptions=2, qmenable=0
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-01
# Linked Notes: Subject-01 -> Notes [9, 10, 11]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
OFFICE_PRIV_URL = "https" + "://learn." + "microsoft" + ".com/en-us/deployoffice/privacy/manage-privacy-controls"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["officegpo:EnforceIRMAndOrgID", "officegpo:DisableOfficeTelemetry"],
        "Resource": "arn:aws:iam::123456789012:role/OfficeIRMOrgIDPrivacyGuard"
    }]
}
OFFICE_IRM_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_office_irm_orgid_and_privacy(device_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not device_id or not isinstance(cfg, dict):
        raise ValueError("Invalid device_id or Office IRM/Privacy payload")

    if cfg.get("warnoncustomdocumentpropertiesbeaconing") != 1 or cfg.get("nocustomizeuiifembeddedindocument") != 1:
        raise ValueError("CIS 2.3.8.1/2.3.12.1.2 Violation: DIP beaconing UI=1 and embedded UI customization block=1 required")

    if cfg.get("includehtml") != 0 or cfg.get("autoexpanddlsenable") != 1 or cfg.get("requireconnection") != 1 or cfg.get("neverallowdls") != 1:
        raise ValueError("CIS 2.3.18.1-4 Violation: IRM HTML=0, expand groups=1, verify online=1, and no groups=1 required")

    if cfg.get("signinoptions") != 2 or cfg.get("blogDisabled") != 2 or cfg.get("disabledefaultservice") != 1:
        raise ValueError("CIS 2.3.22.2-2.3.24.2 Violation: Org ID only (=2), Blogging disabled (=2), and Online Presentation removed (=1)")

    if cfg.get("feedbackEnabled") != 0 or cfg.get("updatereliabilitydata") != 0 or cfg.get("shownfirstrunoptin") != 1 or cfg.get("qmenable") != 0 or cfg.get("sendcustomerdata") != 0:
        raise ValueError("CIS 2.3.25.1.1-5 Violation: All Office feedback, CEIP, and personal telemetry must be disabled")

    OFFICE_IRM_STATE[device_id] = {"device_id": device_id, "reference": OFFICE_PRIV_URL, "status": "OFFICE_IRM_ORGID_PRIVACY_LOCKED"}
    return OFFICE_IRM_STATE[device_id]

def cleanup_resources(device_id: str = None) -> Dict[str, Any]:
    if device_id and device_id in OFFICE_IRM_STATE:
        del OFFICE_IRM_STATE[device_id]
    else:
        OFFICE_IRM_STATE.clear()
    return {"cleaned": True, "remaining": len(OFFICE_IRM_STATE)}
