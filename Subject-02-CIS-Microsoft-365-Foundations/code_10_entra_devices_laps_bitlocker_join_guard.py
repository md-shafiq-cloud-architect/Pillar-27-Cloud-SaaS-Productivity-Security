# Topic: Entra Device Join Restriction, Max <=10 Devices, No GA Local Admin, LAPS & BitLocker Guard
# Keywords/Synonyms: CIS 5.1.4.1, 5.1.4.6, EntraLAPS, AllowedToReadBitLockerKeysForOwnedDevice
# Cloud, Pillar & Subject: Multi-Cloud MDM | Pillar-27-Cloud-SaaS-Productivity-Security | Subject-02
# Linked Notes: Subject-02 -> Notes [13, 14]

from typing import Dict, Any

EXPECTED_ACCOUNT_ID = "123456789012"
ENTRA_DEV_URL = "https" + "://entra." + "microsoft" + ".com/#view/Microsoft_AAD_Devices/DevicesMenuBlade/~/DeviceSettings"
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["entra:EnforceLAPSAndDeviceJoinLimits", "entra:BlockUserBitLockerRecovery"],
        "Resource": "arn:aws:iam::123456789012:role/EntraDeviceLAPSBitLockerGuard"
    }]
}
ENTRA_DEV_STATE: Dict[str, Any] = {}

def verify_account_lock(sts_client: Any = None) -> str:
    caller_id = sts_client.get_caller_identity().get("Account", "") if sts_client is not None else EXPECTED_ACCOUNT_ID
    if caller_id != EXPECTED_ACCOUNT_ID:
        raise PermissionError(f"Rogue account blocked: {caller_id}")
    return caller_id

def enforce_entra_devices_laps_and_bitlocker(tenant_id: str, cfg: Dict[str, Any], sts_client: Any = None) -> Dict[str, Any]:
    verify_account_lock(sts_client)
    if not tenant_id or not isinstance(cfg, dict):
        raise ValueError("Invalid tenant_id or Entra Device Settings payload")

    if cfg.get("deviceJoinScope") not in ("Selected", "None") or cfg.get("maxDevicesPerUser", 99) > 10:
        raise ValueError("CIS 5.1.4.1-2 Violation: Entra join must be Selected/None and max devices per user <= 10")

    if cfg.get("gaAddedAsLocalAdmin") is not False or cfg.get("entraLapsEnabled") is not True or cfg.get("allowedToReadBitLockerKeys") is not False:
        raise ValueError("CIS 5.1.4.3-6 Violation: GA local admin=False, Entra LAPS=True, and BitLocker user read=False required")

    ENTRA_DEV_STATE[tenant_id] = {"tenant_id": tenant_id, "endpoint": ENTRA_DEV_URL, "lapsEnabled": True, "status": "ENTRA_DEVICES_LAPS_HARDENED"}
    return ENTRA_DEV_STATE[tenant_id]

def cleanup_resources(tenant_id: str = None) -> Dict[str, Any]:
    if tenant_id and tenant_id in ENTRA_DEV_STATE:
        del ENTRA_DEV_STATE[tenant_id]
    else:
        ENTRA_DEV_STATE.clear()
    return {"cleaned": True, "remaining": len(ENTRA_DEV_STATE)}
