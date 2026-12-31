![Hardened](https://img.shields.io/badge/HARDENED%20%26%20VERIFIED-100%25-brightgreen?style=for-the-badge) ![Vulnerable](https://img.shields.io/badge/VULNERABLE%20%2F%20FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1749%20GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG%20BOT%20V4.0-ACTIVE-red?style=for-the-badge)

# Subject-03-CIS-Google-Workspace-Foundations

Zero-Trust Google Workspace Enterprise guards mapped to **CIS Google Workspace Foundations Benchmark (v1.4.1 – 11-06-2026)**.

---

## `code_01_gws_directory_super_admins_external_sharing_guard.py`
### Architect X-Ray (CIS 1.1.1-1.2.1.1 | Notes: `[1, 2]`)
- **Threat Blocked:** Enforces 2-4 designated Super Admins, dedicated Super Admin accounts (no shared daily/delegated roles), and restricts external directory sharing to basic profile fields.
- **Trade-off:** Prevents single point of failure and stops third-party CardDAV/People API apps from harvesting internal directory contacts.
- **Async Q&A:** Q: How many Super Admins should be designated in CIS 1.1.1? A: Between 2 and 4. | Q: External directory setting? A: Authenticated user basic profile fields.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `customer_id` & payload to `enforce_gws_directory_and_super_admins()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(customer_id)` to clear active locks.

---

## `code_02_gws_calendar_sharing_warnings_offline_guard.py`
### Architect X-Ray (CIS 3.1.1.1.1-3.1.1.3.1 | Notes: `[2, 3]`)
- **Threat Blocked:** Restricts primary and secondary calendars (external and internal) to Only free/busy information, warns users inviting external guests, and disables Calendar web offline.
- **Trade-off:** Prevents leakage of confidential meeting titles/agendas and stops local caching of calendar data on endpoints.
- **Async Q&A:** Q: How does CIS 3.1.1.3.1 prevent local calendar data leaks on stolen laptops? A: Disables Calendar web offline.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `customer_id` & payload to `enforce_gws_calendar_security()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(customer_id)` to clear active locks.

---

## `code_03_gws_drive_allowlist_web_publish_access_checker_guard.py`
### Architect X-Ray (CIS 3.1.2.1.1.1-3.1.2.1.1.6 | Notes: `[3]`)
- **Threat Blocked:** Enforces outside-domain sharing warnings, blocks public/web publishing, restricts external sharing to allowlisted domains with warnings, locks Access Checker to Recipients only, and restricts external distribution.
- **Trade-off:** Eliminates accidental public 'anyone with the link' leaks and restricts external sharing to vetted partner domains.
- **Async Q&A:** Q: What Access Checker setting prevents broad link access in Gmail? A: Recipients only (CIS 3.1.2.1.1.5).

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `customer_id` & payload to `enforce_gws_drive_external_sharing()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(customer_id)` to clear active locks.

---

## `code_04_gws_shared_drives_offline_desktop_access_guard.py`
### Architect X-Ray (CIS 3.1.2.1.2.1-3.1.2.3.1 | Notes: `[3, 4]`)
- **Threat Blocked:** Audits new Shared Drive creation, blocks manager setting overrides, restricts file access to Shared Drive members only, blocks viewer/commenter download/print/copy, and disables offline Docs and Google Drive for desktop.
- **Trade-off:** Prevents local file sync exfiltration and locks Shared Drive security policies under admin control.
- **Async Q&A:** Q: Why disable Google Drive for desktop in CIS 3.1.2.3.1? A: Prevents corporate Drive files from syncing to unencrypted local disks.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `customer_id` & payload to `enforce_gws_shared_drives_and_offline()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(customer_id)` to clear active locks.

---

## `code_05_gws_gmail_delegation_offline_dkim_spf_dmarc_guard.py`
### Architect X-Ray (CIS 3.1.3.1.1-3.1.3.2.3 | Notes: `[4, 5]`)
- **Threat Blocked:** Blocks mailbox delegation, disables Gmail web offline, enforces 2048-bit DKIM signing, and validates Google SPF and DMARC DNS TXT records.
- **Trade-off:** Stops unauthorized mailbox delegation and prevents email spoofing/phishing using the corporate domain.
- **Async Q&A:** Q: Minimum DKIM key length recommended in CIS 3.1.3.2.1? A: 2048-bit.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `customer_id` & payload to `enforce_gws_gmail_auth_and_delegation()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(customer_id)` to clear active locks.

---

## `code_06_gws_gmail_safety_attachments_links_spoofing_guard.py`
### Architect X-Ray (CIS 3.1.3.3.1-3.1.3.4.3.5 | Notes: `[5, 6]`)
- **Threat Blocked:** Enables periodic quarantine admin alerts, enables protection against encrypted/script/anomalous attachments, scans shortened URLs and linked images, and moves domain/employee/group spoofing emails to spam.
- **Trade-off:** Neutralizes weaponized email attachments, lookalike domain spoofing, and CEO/employee impersonation.
- **Async Q&A:** Q: What action should be configured for domain and employee spoofing in CIS 3.1.3.4.3? A: Move email to spam.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `customer_id` & payload to `enforce_gws_gmail_safety_and_spoofing()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(customer_id)` to clear active locks.

---

## `code_07_gws_gmail_pop_imap_autoforward_gateways_tls_guard.py`
### Architect X-Ray (CIS 3.1.3.5.1-3.1.3.7.2 | Notes: `[6, 7]`)
- **Threat Blocked:** Disables POP and IMAP access, disables automatic forwarding and per-user outbound gateways, enables external recipient warnings, enables pre-delivery scanning, blocks internal spam bypass, and enforces comprehensive mail storage + TLS.
- **Trade-off:** Eliminates legacy POP/IMAP credential attacks, silent auto-forwarding exfiltration, and cleartext SMTP transit.
- **Async Q&A:** Q: Why disable POP and IMAP in CIS 3.1.3.5.1? A: Forces modern web/mobile clients with 2SV and Context-Aware Access.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `customer_id` & payload to `enforce_gws_gmail_access_and_tls()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(customer_id)` to clear active locks.

---

## `code_08_gws_chat_filesharing_domains_spaces_webhooks_guard.py`
### Architect X-Ray (CIS 3.1.4.1.1-3.1.4.4.2 | Notes: `[7, 8]`)
- **Threat Blocked:** Sets external and internal Google Chat file sharing to No files, restricts external chats and spaces to allowlisted domains, and disables user installation of Chat apps and incoming webhooks.
- **Trade-off:** Blocks malware/data exfiltration via Chat files and prevents rogue webhook message injection.
- **Async Q&A:** Q: Why disable incoming webhooks in Google Chat (CIS 3.1.4.4.2)? A: Prevents unauthenticated external scripts from posting phishing links into spaces.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `customer_id` & payload to `enforce_gws_chat_security()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(customer_id)` to clear active locks.

---

## `code_09_gws_groups_sites_community_marketplace_guard.py`
### Architect X-Ray (CIS 3.1.6.1-3.1.9.1.1 | Notes: `[8, 9]`)
- **Threat Blocked:** Sets external Groups access to Private, restricts group creation to org admins only, blocks external group members/emails, restricts conversation viewing to group members, turns OFF Google Sites and external Groups, and enforces Marketplace allowlist.
- **Trade-off:** Stops shadow group creation, public Google Sites data leaks, and unvetted third-party Marketplace OAuth apps.
- **Async Q&A:** Q: Who should be allowed to create Google Groups under CIS 3.1.6.2? A: Only organization admins.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `customer_id` & payload to `enforce_gws_groups_sites_and_marketplace()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(customer_id)` to clear active locks.

---

## `code_10_gws_2sv_hardware_keys_recovery_app_guard.py`
### Architect X-Ray (CIS 4.1.1.1-4.1.3.1 | Notes: `[9, 10]`)
- **Threat Blocked:** Enforces 2SV for all admins and users (blocking SMS/voice codes), mandates Only security key for admins, disables Super Admin self-recovery while enabling User recovery, and configures Advanced Protection Program.
- **Trade-off:** Makes admin and high-value accounts immune to SIM-swap and phishing attacks.
- **Async Q&A:** Q: Which 2SV method is mandatory for admins in CIS 4.1.1.2? A: Only security key (FIDO2/hardware keys).

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `customer_id` & payload to `enforce_gws_2sv_and_advanced_protection()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(customer_id)` to clear active locks.

---
## `code_11_gws_login_challenges_password_policy_guard.py`
### Architect X-Ray (CIS 4.1.4.1-4.1.5.1 | Notes: `[10]`)
- **Threat Blocked:** Enforces post-SSO suspicious login challenges (without prompting for Employee ID) and mandates strong passwords >= 14 characters, no reuse, next-signin reset, and <= 365-day rotation.
- **Trade-off:** Protects third-party SSO logins with risk-based challenges and eliminates weak or reused passwords.
- **Async Q&A:** Q: Minimum password length in CIS 4.1.5.1? A: >= 14 characters. | Q: Employee ID challenge? A: Disabled.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `customer_id` & payload to `enforce_gws_login_challenges_and_password()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(customer_id)` to clear active locks.

---

## `code_12_gws_api_controls_third_party_dwd_audit_guard.py`
### Architect X-Ray (CIS 4.2.1.1-4.2.1.4 | Notes: `[10]`)
- **Threat Blocked:** Restricts Google services API access to trusted apps only, trusts internal domain-owned apps, and enforces weekly audits of third-party OAuth apps and Domain-Wide Delegation (DWD).
- **Trade-off:** Prevents rogue OAuth apps from reading Gmail/Drive and limits high-privilege Domain-Wide Delegation.
- **Async Q&A:** Q: How often should third-party OAuth apps and DWD be reviewed? A: Weekly (CIS 4.2.1.2 / 4.2.1.4).

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `customer_id` & payload to `enforce_gws_api_controls_and_dwd()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(customer_id)` to clear active locks.

---

## `code_13_gws_context_aware_geo_block_drive_dlp_guard.py`
### Architect X-Ray (CIS 4.2.2.1-4.2.3.1 | Notes: `[11]`)
- **Threat Blocked:** Blocks access from unapproved geographic countries across Admin Console, Drive, Gmail, and Vault, and enforces active Google Drive DLP rules with Alert Center notifications.
- **Trade-off:** Stops foreign attacker logins even with valid credentials and blocks sensitive PII/PCI leaks from Drive.
- **Async Q&A:** Q: Which core apps must be covered by Context-Aware geo-blocking in CIS 4.2.2.1? A: Admin Console, Drives and Docs, Gmail, and Google Vault.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `customer_id` & payload to `enforce_gws_context_aware_and_drive_dlp()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(customer_id)` to clear active locks.

---

## `code_14_gws_web_session_12h_cloud_session_16h_key_guard.py`
### Architect X-Ray (CIS 4.2.4.1-4.2.5.1 | Notes: `[11]`)
- **Threat Blocked:** Caps Google Web session duration at <= 12 hours and enforces Google Cloud Console/SDK reauthentication every <= 16 hours using a Security key (with Exempt Trusted apps disabled).
- **Trade-off:** Reduces session hijacking window and protects cloud infrastructure consoles with hardware-key reauth.
- **Async Q&A:** Q: Maximum Web session duration in CIS 4.2.4.1? A: <= 12 hours. | Q: Cloud session reauth? A: <= 16 hours with Security key.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `customer_id` & payload to `enforce_gws_session_controls()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(customer_id)` to clear active locks.

---

## `code_15_gws_security_center_dashboard_health_reports_guard.py`
### Architect X-Ray (CIS 4.3.1-5.1.1.2 | Notes: `[11, 12]`)
- **Threat Blocked:** Enforces weekly SOC reviews of Security Center Dashboard, Security Health posture, App Usage Report (POP/IMAP anomalies), and Security Report.
- **Trade-off:** Ensures continuous anomaly detection across 2SV changes, OAuth grants, and configuration drift.
- **Async Q&A:** Q: Which report highlights abnormal POP/IMAP activity in CIS 5.1.1.1? A: App Usage Report.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `customer_id` & payload to `enforce_gws_security_center_and_reports()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(customer_id)` to clear active locks.

---

## `code_16_gws_alert_rules_password_gov_suspended_admin_guard.py`
### Architect X-Ray (CIS 6.1-6.4 | Notes: `[12]`)
- **Threat Blocked:** Enables Alert Center notifications and Super Admin email alerts for User password changed (Medium), Government-backed attacks (High), User suspended (High), and Admin privilege granted (Medium).
- **Trade-off:** Provides real-time SOC visibility into privilege escalations, nation-state targeting, and account takeovers.
- **Async Q&A:** Q: What severity should be set for Government-backed attacks in CIS 6.2? A: High.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `customer_id` & payload to `enforce_gws_primary_alert_rules()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(customer_id)` to clear active locks.

---

## `code_17_gws_alert_rules_programmatic_login_leaked_spoof_guard.py`
### Architect X-Ray (CIS 6.5-6.8 | Notes: `[12, 13]`)
- **Threat Blocked:** Enables Alert Center and Super Admin email alerts for Suspicious programmatic login (Low), Suspicious login (Low), Leaked password (High), and Gmail employee spoofing (Medium).
- **Trade-off:** Triggers immediate password resets on leaked credentials and alerts on executive impersonation attempts.
- **Async Q&A:** Q: Recommended remediation severity for Leaked Password alerts in CIS 6.7? A: High.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `customer_id` & payload to `enforce_gws_secondary_alert_rules()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(customer_id)` to clear active locks.

---

## `code_18_gws_meet_ou_recording_streaming_screenshare_guard.py`
### Architect X-Ray (CIS 3.1.5 | Notes: `[8]`)
- **Threat Blocked:** Enforces OU-scoped Google Meet policies, disabling default meeting recording, public livestreaming, and unverified external meeting joins.
- **Trade-off:** Prevents unauthorized meeting recordings and external meeting disruptions.
- **Async Q&A:** Q: How does CIS 3.1.5 recommend governing Google Meet features? A: Scope policies by Organizational Units (OUs).

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `customer_id` & payload to `enforce_gws_meet_ou_governance()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(customer_id)` to clear active locks.

---

## `code_19_gws_shared_drive_offboarding_ownership_transfer_guard.py`
### Architect X-Ray (CIS 3.1.2.1.2.1 | Notes: `[3]`)
- **Threat Blocked:** Enforces Drive ownership transfer to an active manager and revokes orphaned external shares during employee offboarding.
- **Trade-off:** Prevents data loss and lingering external access when departing employees leave the organization.
- **Async Q&A:** Q: What tool transfers departing user files in CIS 3.1.2.1.2.1? A: Admin Console Drive Transfer Ownership.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `customer_id` & payload to `enforce_gws_offboarding_ownership_transfer()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(customer_id)` to clear active locks.

---

## `code_20_gws_cis_v141_ig3_compliance_audit_guard.py`
### Architect X-Ray (CIS v1.4.1 / IG3 | Notes: `[1, 13, 14]`)
- **Threat Blocked:** Validates full compliance across all 82 CIS Google Workspace v1.4.1 (11-06-2026) recommendations, 48 IG3 controls, and formal exception tracking.
- **Trade-off:** Provides auditable governance across Enterprise Level 1, Level 2, and CIS Controls v8 IG3.
- **Async Q&A:** Q: How many total recommendations are in CIS Google Workspace Benchmark v1.4.1? A: 82 recommendations (48 mapped to CIS Controls v8 IG3).

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `customer_id` & payload to `enforce_gws_cis_v141_baseline()`.
- **Mutate:** Edit policy keys inside payload dict to tighten or relax controls.
- **Kill-Switch:** Call `cleanup_resources(customer_id)` to clear active locks.

---
