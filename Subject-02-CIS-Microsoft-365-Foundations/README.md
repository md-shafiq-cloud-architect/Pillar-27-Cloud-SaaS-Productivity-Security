![Hardened](https://img.shields.io/badge/HARDENED%20%26%20VERIFIED-100%25-brightgreen?style=for-the-badge) ![Vulnerable](https://img.shields.io/badge/VULNERABLE%20%2F%20FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1749%20GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG%20BOT%20V4.0-ACTIVE-red?style=for-the-badge)

# Subject-02-CIS-Microsoft-365-Foundations

Zero-Trust Microsoft 365, Entra ID, Defender, Purview, Intune, Exchange, SharePoint, Teams & Fabric guards mapped to **CIS Microsoft 365 Foundations Benchmark (v8.0.0 – 12-18-2026)**.

---

## `code_01_m365_cloud_admins_breakglass_footprint_guard.py`
### Architect X-Ray (CIS 1.1.1-1.1.4 | Notes: `[2]`)
- **Threat Blocked:** Enforces cloud-only admin accounts, 2 unlicensed .onmicrosoft.com break-glass accounts, 2-4 Global Admins, and reduced app footprint.
- **Trade-off:** Prevents on-prem AD compromise from cascading to cloud Global Admins and eliminates phishing vectors on admin mailboxes.
- **Async Q&A:** Q: How many Global Admins are allowed in CIS 1.1.3? A: Between 2 and 4. | Q: Break-glass domain? A: .onmicrosoft.com.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `tenant_id` & payload to `enforce_m365_admin_hygiene()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(tenant_id)` to clear active locks.

---

## `code_02_m365_groups_shared_mailbox_password_session_guard.py`
### Architect X-Ray (CIS 1.2.1-1.3.3 | Notes: `[2, 3, 4]`)
- **Threat Blocked:** Locks unapproved public M365 groups to Private, blocks direct sign-in to shared mailboxes, sets password expiration to Never Expire, enforces <=3h idle session timeout, and blocks external calendar sharing.
- **Trade-off:** Shared mailboxes can only be accessed via delegated permissions; unmanaged web sessions auto-logout within 3 hours.
- **Async Q&A:** Q: Why block sign-in on shared mailboxes? A: Prevents attackers from resetting the shared mailbox password to log in directly.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `tenant_id` & payload to `enforce_m365_groups_and_org_settings()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(tenant_id)` to clear active locks.

---

## `code_03_m365_store_forms_lockbox_storage_sway_bookings_guard.py`
### Architect X-Ray (CIS 1.3.4-1.3.9 | Notes: `[4, 5]`)
- **Threat Blocked:** Blocks user-owned Office Store add-ins/trials, enables internal phishing protection for Forms, enables Customer Lockbox, blocks third-party web storage, blocks external Sway sharing, and restricts Bookings.
- **Trade-off:** Requires explicit admin approval before Microsoft engineers can access tenant data during support.
- **Async Q&A:** Q: What does Customer Lockbox enforce in CIS 1.3.6? A: Requires explicit tenant admin approval for all Microsoft support data access requests.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `tenant_id` & payload to `enforce_m365_lockbox_and_services()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(tenant_id)` to clear active locks.

---

## `code_04_defender_safelinks_attachments_antiphish_guard.py`
### Architect X-Ray (CIS 2.1.1-2.1.7 | Notes: `[5, 6]`)
- **Threat Blocked:** Enforces Safe Links across Email/Teams/Office without click-through, enables Common Attachment Types Filter, enables Safe Attachments Block + SPO/Teams ATP, alerts admins on outbound spam, and sets Anti-Phishing threshold >= 3.
- **Trade-off:** Detonates suspicious attachments in a cloud sandbox before delivery and blocks impersonation spoofing.
- **Async Q&A:** Q: Minimum PhishThresholdLevel in CIS 2.1.7? A: 3 (More Aggressive). | Q: Safe Attachments action? A: Block.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `tenant_id` & payload to `enforce_defender_safelinks_and_antiphish()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(tenant_id)` to clear active locks.

---

## `code_05_defender_spf_dkim_dmarc_attachment_filter_guard.py`
### Architect X-Ray (CIS 2.1.8-2.1.11 | Notes: `[6, 7]`)
- **Threat Blocked:** Enforces SPF (-all/~all), valid DKIM signing, DMARC (p=quarantine/reject), and comprehensive attachment filtering blocking >=90% (>=168) dangerous file extensions.
- **Trade-off:** Blocks unauthenticated domain spoofing and archives/scripts like .7z, .iso, .ps1, .vbs, .hta, and .lnk.
- **Async Q&A:** Q: Why publish v=spf1 -all on parked domains? A: Prevents attackers from spoofing unused domains owned by the organization.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `tenant_id` & payload to `enforce_email_auth_and_attachment_filter()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(tenant_id)` to clear active locks.

---

## `code_06_defender_antispam_priority_casb_zap_air_guard.py`
### Architect X-Ray (CIS 2.1.12-2.4.5 | Notes: `[8, 9]`)
- **Threat Blocked:** Clears connection filter IP allowlists, disables safe list, clears allowed sender domains, caps outbound spam limits (<=500/hr external, <=1000/day), applies Strict protection to Priority Accounts, and enables Teams ZAP and AIR auto-remediation.
- **Trade-off:** Zero-trust spam filtering with no domain/IP bypasses and automated soft-deletion of malicious email clusters.
- **Async Q&A:** Q: How does Teams ZAP protect users in CIS 2.4.4? A: Retroactively blocks malicious messages in Teams chats up to 48 hours after delivery.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `tenant_id` & payload to `enforce_defender_antispam_and_zap_air()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(tenant_id)` to clear active locks.

---

## `code_07_purview_audit_dlp_copilot_sensitivity_guard.py`
### Architect X-Ray (CIS 3.1.1-3.3.1 | Notes: `[10]`)
- **Threat Blocked:** Enables Microsoft 365 Unified Audit Log search, enforces DLP policies across Exchange/SPO/OneDrive/Teams and Microsoft 365 Copilot, and publishes Sensitivity Label policies.
- **Trade-off:** Prevents sensitive PII/financial data from leaking via Teams messages or Copilot AI prompts.
- **Async Q&A:** Q: Why publish DLP policies for Copilot users in CIS 3.2.3? A: Prevents Microsoft 365 Copilot from processing or surfacing sensitive labelled data.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `tenant_id` & payload to `enforce_purview_audit_and_copilot_dlp()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(tenant_id)` to clear active locks.

---

## `code_08_intune_noncompliant_default_byod_block_guard.py`
### Architect X-Ray (CIS 4.1-4.2 | Notes: `[11]`)
- **Threat Blocked:** Marks devices without an assigned compliance policy as Not Compliant (secureByDefault=True) and blocks personally owned (BYOD) device enrollment by default.
- **Trade-off:** Prevents unmonitored or personal BYOD endpoints from enrolling into corporate Intune management.
- **Async Q&A:** Q: What happens to devices without a compliance policy under CIS 4.1? A: Marked Not Compliant (secureByDefault = True).

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `tenant_id` & payload to `enforce_intune_compliance_and_byod_block()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(tenant_id)` to clear active locks.

---

## `code_09_entra_users_groups_mfa_portal_shadow_it_guard.py`
### Architect X-Ray (CIS 5.1.2.1-5.1.3.4 | Notes: `[11, 12, 13]`)
- **Threat Blocked:** Disables legacy per-user MFA, blocks user app registrations and Shadow IT tenant creation, restricts Entra admin center access, hides Keep Me Signed In, disables self-service email sign-ups, and blocks non-admin Security/M365 group creation.
- **Trade-off:** Stops OAuth consent phishing app creation and prevents 90-day persistent browser tokens on shared PCs.
- **Async Q&A:** Q: Why disable legacy Per-User MFA in CIS 5.1.2.1? A: Avoids conflicts with modern Conditional Access MFA Strength policies.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `tenant_id` & payload to `enforce_entra_users_and_groups_lockdown()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(tenant_id)` to clear active locks.

---

## `code_10_entra_devices_laps_bitlocker_join_guard.py`
### Architect X-Ray (CIS 5.1.4.1-5.1.4.6 | Notes: `[13, 14]`)
- **Threat Blocked:** Restricts Entra device join to Selected/None, caps max devices per user <= 10, prevents GA role from becoming local admin on join, enables Microsoft Entra LAPS, and blocks users from self-recovering BitLocker keys.
- **Trade-off:** Prevents Global Admin token theft on compromised workstations and protects BitLocker recovery keys.
- **Async Q&A:** Q: Maximum devices per user in CIS 5.1.4.2? A: <= 10. | Q: User BitLocker key recovery? A: Restricted.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `tenant_id` & payload to `enforce_entra_devices_laps_and_bitlocker()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(tenant_id)` to clear active locks.

---
## `code_11_entra_apps_consent_secrets_workload_pim_guard.py`
### Architect X-Ray (CIS 5.1.5.1-5.1.5.9 | Notes: `[14, 15, 16]`)
- **Threat Blocked:** Blocks user OAuth consent, enables Admin Consent workflow, blocks plaintext app password addition, caps secret/cert lifetimes <= 180 days, prohibits permanent workload roles, strips credentials from Microsoft-owned SPs (CVE-2025-53786), and enforces assignment on dev/admin apps (ConsentFix defense).
- **Trade-off:** Eliminates illicit OAuth app consent grants, stale client secrets, and AuthCodeFix phishing.
- **Async Q&A:** Q: Which vulnerability involves credentials on Microsoft-owned service principals? A: CVE-2025-53786. | Q: Max secret/cert lifetime? A: <= 180 days.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `tenant_id` & payload to `enforce_entra_enterprise_apps_hardening()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(tenant_id)` to clear active locks.

---

## `code_12_entra_external_b2b_cross_tenant_phs_guard.py`
### Architect X-Ray (CIS 5.1.6.1-5.1.8.1 | Notes: `[16, 17]`)
- **Threat Blocked:** Restricts guest invitations to allowed domains and admins/inviters, blocks outbound B2B direct connect (Teams shared channels), limits outbound B2B collaboration, and enforces hybrid Password Hash Sync.
- **Trade-off:** Prevents unauthorized cross-tenant Teams connections and enables leaked-credential detection.
- **Async Q&A:** Q: Why block outbound B2B direct connect by default in CIS 5.1.6.4? A: Prevents unlogged data sharing in external Teams shared channels.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `tenant_id` & payload to `enforce_entra_external_b2b_and_phs()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(tenant_id)` to clear active locks.

---

## `code_13_entra_ca_phish_resistant_mfa_legacy_risk_guard.py`
### Architect X-Ray (CIS 5.2.2.1-5.2.2.8 | Notes: `[17, 18, 19]`)
- **Threat Blocked:** Enforces Phishing-Resistant MFA (FIDO2 Passkey/WHfB) for all users and admins, blocks legacy authentication protocols, caps admin session frequency <= 4h (non-persistent), enforces remediation on High user risk, and blocks Medium/High sign-in risk.
- **Trade-off:** Neutralizes Adversary-in-the-Middle (AiTM) token theft and legacy protocol password spray.
- **Async Q&A:** Q: Which MFA methods satisfy Phishing-Resistant MFA Strength? A: FIDO2 Passkeys, Windows Hello for Business, or Certificate-Based Auth.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `tenant_id` & payload to `enforce_entra_ca_mfa_and_risk_policies()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(tenant_id)` to clear active locks.

---

## `code_14_entra_ca_device_code_token_protection_geo_guard.py`
### Architect X-Ray (CIS 5.2.2.9-5.2.2.18 | Notes: `[19, 20, 21, 22]`)
- **Threat Blocked:** Requires compliant/hybrid-joined devices for auth and security info registration, blocks Device Code flow and Authentication Transfer, enforces Token Protection on session tokens, enforces exclusionary geo-fencing, and caps member reauth <= 7d and guest reauth <= 24h.
- **Trade-off:** Blocks Storm-2372 device code phishing and cryptographically binds Primary Refresh Tokens (PRT) to the device.
- **Async Q&A:** Q: How does Token Protection in CIS 5.2.2.16 stop session replay? A: Cryptographically binds session tokens to the originating device TPM.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `tenant_id` & payload to `enforce_entra_ca_token_and_device_flows()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(tenant_id)` to clear active locks.

---

## `code_15_entra_auth_methods_sspr_pim_access_reviews_guard.py`
### Architect X-Ray (CIS 5.2.3.1-5.3.5 | Notes: `[22, 23, 24, 25]`)
- **Threat Blocked:** Configures Authenticator app/geo context against MFA fatigue, disables SMS/Voice/Email OTP/Authenticator Lite, enforces lockout threshold <= 10 (>= 60s), disables SSPR for admins, and requires PIM activation approval and monthly Access Reviews.
- **Trade-off:** Eliminates SIM-swap MFA attacks, MFA push fatigue, and standing Global Administrator privileges.
- **Async Q&A:** Q: Why disable Authenticator Lite on companion apps in CIS 5.2.3.10? A: Lacks full MFA fatigue context and modern phishing protections.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `tenant_id` & payload to `enforce_entra_auth_methods_and_pim()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(tenant_id)` to clear active locks.

---

## `code_16_exchange_audit_autoforward_smtp_directsend_guard.py`
### Architect X-Ray (CIS 6.1.1-6.5.5 | Notes: `[25, 26, 27, 28]`)
- **Threat Blocked:** Enables org-wide mailbox auditing with 0 bypasses, blocks all auto-forwarding rules/outbound forwarding, removes domain whitelists in transport rules, tags external senders, enforces Modern Auth, disables SMTP AUTH, and rejects Direct Send submissions.
- **Trade-off:** Stops BEC mailbox exfiltration rules and unauthenticated internal domain spoofing via Direct Send.
- **Async Q&A:** Q: What attack does RejectDirectSend = True in CIS 6.5.5 block? A: Unauthenticated spoofed internal phishing sent directly to the tenant MX endpoint.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `tenant_id` & payload to `enforce_exchange_online_hardening()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(tenant_id)` to clear active locks.

---

## `code_17_sharepoint_onedrive_sharing_guest_expiry_malware_guard.py`
### Architect X-Ray (CIS 7.2.1-7.3.1 | Notes: `[28, 29, 30]`)
- **Threat Blocked:** Blocks legacy auth in SharePoint, disables OneDrive external sharing, blocks guests from resharing items they don't own, defaults sharing links to View, caps guest expiration <= 30d and verification reauth <= 15d, and blocks infected file downloads.
- **Trade-off:** Prevents unauthorized guest resharing and blocks download of malware-flagged SharePoint files.
- **Async Q&A:** Q: Maximum guest access expiration in CIS 7.2.8? A: <= 30 days. | Q: Verification code reauth? A: <= 15 days.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `tenant_id` & payload to `enforce_sharepoint_and_onedrive_security()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(tenant_id)` to clear active locks.

---

## `code_18_teams_federation_unmanaged_trial_apps_guard.py`
### Architect X-Ray (CIS 8.1.1-8.4.1 | Notes: `[30, 31]`)
- **Threat Blocked:** Disables unapproved third-party cloud storage in Teams, restricts email into channels, disables external federation, blocks unmanaged consumer Teams accounts, blocks trial-only tenants, and restricts third-party/custom apps.
- **Trade-off:** Mitigates DarkGate and Midnight Blizzard external Teams phishing and trial-tenant social engineering.
- **Async Q&A:** Q: Why block communication with trial-only Teams tenants in CIS 8.2.4? A: Attackers routinely spin up free trial tenants to launch social engineering attacks.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `tenant_id` & payload to `enforce_teams_federation_and_apps()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(tenant_id)` to clear active locks.

---

## `code_19_teams_meetings_lobby_presenter_chat_recording_guard.py`
### Architect X-Ray (CIS 8.5.1-8.6.1 | Notes: `[31, 32, 33]`)
- **Threat Blocked:** Blocks anonymous users from joining or starting meetings, blocks dial-in lobby bypass, restricts presenters to organizers/co-organizers, blocks external screen control, disables untrusted external meeting chat, disables cloud recording by default, and routes user security reports to internal SOC.
- **Trade-off:** Prevents meeting bombing, GIFShell exploits in external meeting chats, and unauthorized recordings.
- **Async Q&A:** Q: Where should user-reported Teams security concerns be routed in CIS 8.6.1? A: My reporting mailbox only (internal SOC).

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `tenant_id` & payload to `enforce_teams_meeting_hardening()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(tenant_id)` to clear active locks.

---

## `code_20_fabric_powerbi_guest_publish_web_r_python_api_guard.py`
### Architect X-Ray (CIS 9.1.1-9.1.12 | Notes: `[33, 34, 35]`)
- **Threat Blocked:** Restricts guest access in Microsoft Fabric/Power BI, disables new Publish-to-Web public embed codes, disables R and Python visuals, enables sensitivity labels on exports, disables org-wide shareable links, blocks ResourceKey auth, and restricts Service Principal APIs.
- **Trade-off:** Prevents public data leaks via Publish-to-Web and arbitrary code execution in R/Python visuals.
- **Async Q&A:** Q: Why disable R and Python visuals in Power BI (CIS 9.1.5)? A: Prevents arbitrary script execution and data exfiltration inside shared reports.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `tenant_id` & payload to `enforce_fabric_powerbi_governance()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(tenant_id)` to clear active locks.

---
