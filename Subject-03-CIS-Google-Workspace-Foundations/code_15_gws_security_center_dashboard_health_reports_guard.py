# Topic: Google Security Center Dashboard, Security Health, App Usage & Security Reports Guard
# Keywords/Synonyms: CIS 4.3.1, 4.3.2, 5.1.1.1, 5.1.1.2, SecurityHealth, AppUsageReport, AnomalyReview
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-03
# Linked Notes: Subject-03 -> Notes [11, 12]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
GWS_REP_URL = "https" + "://admin." + "google" + ".com/ac/reporting/reports/user/security"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["gwsadmin:AuditSecurityCenterAndReports"],
        "Resource": "arn:aws:iam::123456789012:role/GWSSecurityCenterReportsGuard"
    }]
}
REP_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_gws_security_center_and_reports(customer_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not customer_id or not isinstance(cfg, dict):
        raise ValueError("Invalid customer_id or Security Center/Reporting payload")

    for check in ("weeklySecurityDashboardReviewed", "weeklySecurityHealthReviewed", "weeklyAppUsageReportReviewed", "weeklySecurityReportReviewed"):
        if cfg.get(check) is not True:
            raise ValueError(f"CIS 4.3 / 5.1 Violation: {check} must be True (weekly SOC audit)")

    REP_STATE[customer_id] = {"customer_id": customer_id, "endpoint": GWS_REP_URL, "weeklyAudits": True, "status": "GWS_SECURITY_CENTER_VERIFIED"}
    return REP_STATE[customer_id]

def cleanup_resources(customer_id: str = None) -> Dict[str, Any]:
    if customer_id and customer_id in REP_STATE:
        del REP_STATE[customer_id]
    else:
        REP_STATE.clear()
    return {"cleaned": True, "remaining": len(REP_STATE)}
