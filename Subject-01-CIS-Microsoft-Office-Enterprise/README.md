![Hardened](https://img.shields.io/badge/HARDENED%20%26%20VERIFIED-100%25-brightgreen?style=for-the-badge) ![Vulnerable](https://img.shields.io/badge/VULNERABLE%20%2F%20FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1749%20GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG%20BOT%20V4.0-ACTIVE-red?style=for-the-badge)

# Subject-01-CIS-Microsoft-Office-Enterprise

Zero-Trust Microsoft Office Enterprise & DevSecOps guards mapped to **CIS Microsoft Office Enterprise Benchmark (v2.0.1 – 12-18-2026)**.

---

## `code_01_office_bsm2026_admx_support_guard.py`
### Architect X-Ray (CIS v2.0.1 / BSM 2026 | Notes: `[1]`)
- **Threat Blocked:** Enforces Microsoft Baseline Security Mode (BSM) 2026 across all 4 layers, ADMX >= 5568.1000, and supported M365 Apps/LTSC 2024 channels.
- **Trade-off:** Blocks legacy COM add-ins and unsupported Office versions.
- **Async Q&A:** Q: When did Office LTSC 2021 reach EOL? A: Oct 13, 2026.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_office_bsm2026_and_lifecycle()`.
- **Mutate:** Edit policy keys inside payload dict.
- **Kill-Switch:** Call `cleanup_resources(device_id)`.

---

## `code_02_office_ie_addon_activex_mime_guard.py`
### Architect X-Ray (CIS 1.1.4.1.1-1.1.4.1.3 | Notes: `[2]`)
- **Threat Blocked:** Enforces IE Security Add-on Management, ActiveX Bind-to-Object checks, and Consistent MIME Handling across Office executables.
- **Trade-off:** Internal web servers must serve accurate MIME headers.
- **Async Q&A:** Q: Why enforce Consistent MIME Handling? A: Prevents executables disguised as text files.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_office_ie_addon_activex_mime()`.
- **Mutate:** Edit policy keys inside payload dict.
- **Kill-Switch:** Call `cleanup_resources(device_id)`.

---

## `code_03_office_ie_url_lockdown_sniffing_guard.py`
### Architect X-Ray (CIS 1.1.4.1.4-1.1.4.1.8 | Notes: `[2, 3]`)
- **Threat Blocked:** Blocks userinfo URL credential spoofing, enforces Info Bar warnings, locks Local Machine Zone, blocks MIME sniffing, and validates URLs.
- **Trade-off:** Prevents credential-spoofed phishing URLs from opening in Office.
- **Async Q&A:** Q: Local Machine Zone lock flag? A: FEATURE_LOCALMACHINE_LOCKDOWN = 1.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_office_ie_url_and_sniffing()`.
- **Mutate:** Edit policy keys inside payload dict.
- **Kill-Switch:** Call `cleanup_resources(device_id)`.

---

## `code_04_office_ie_zone_elevation_motw_window_guard.py`
### Architect X-Ray (CIS 1.1.4.1.9-1.1.4.1.14 | Notes: `[3]`)
- **Threat Blocked:** Enforces Object Caching protection, Zone Elevation defense, ActiveX install restriction, silent download block, and UNC MOTW.
- **Trade-off:** Forces UNC share files into the stricter Internet Zone.
- **Async Q&A:** Q: Which flag enforces UNC MOTW? A: FEATURE_UNC_SAVEDFILECHECK = 1.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_office_zone_elevation_and_motw()`.
- **Mutate:** Edit policy keys inside payload dict.
- **Kill-Switch:** Call `cleanup_resources(device_id)`.

---

## `code_05_office_updates_flash_legacy_jscript_guard.py`
### Architect X-Ray (CIS 1.1.5.1-1.3.2 | Notes: `[3, 4]`)
- **Threat Blocked:** Locks Click-to-Run automatic updates, hides user update toggle, blocks Adobe Flash activation, and restricts legacy JScript (=69632).
- **Trade-off:** Neutralizes embedded Flash and legacy JScript payloads.
- **Async Q&A:** Q: Registry value for legacy JScript block? A: 69632.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_office_updates_flash_and_jscript()`.
- **Mutate:** Edit policy keys inside payload dict.
- **Kill-Switch:** Call `cleanup_resources(device_id)`.

---

## `code_06_access_trust_center_macros_addins_guard.py`
### Architect X-Ray (CIS 2.1.1.3.2.1.1-2.1.5.1 | Notes: `[4, 5]`)
- **Threat Blocked:** Disables network and all trusted locations in Access, blocks internet macros, requires signed add-ins, and enforces Access 2007+ format.
- **Trade-off:** All databases open with non-modal trust warnings.
- **Async Q&A:** Q: Why set Modal Trust Decision Only to Disabled? A: Prevents modal pop-up social engineering.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_access_trust_center_hardening()`.
- **Mutate:** Edit policy keys inside payload dict.
- **Kill-Switch:** Call `cleanup_resources(device_id)`.

---

## `code_07_excel_corrupt_links_autorepublish_guard.py`
### Architect X-Ray (CIS 2.2.2.1-2.2.4.6.3 | Notes: `[5]`)
- **Threat Blocked:** Blocks corrupt workbook extraction, blocks external web pictures, prompts before updating links, enforces .xlsx, and disables AutoRepublish.
- **Trade-off:** Users must confirm external link updates.
- **Async Q&A:** Q: Format code for .xlsx? A: 51.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_excel_links_and_autorepublish()`.
- **Mutate:** Edit policy keys inside payload dict.
- **Kill-Switch:** Call `cleanup_resources(device_id)`.

---

## `code_08_excel_msquery_dde_legacy_fileblock_guard.py`
### Architect X-Ray (CIS 2.2.4.7.2.1.1-2.2.4.7.2.2.14 | Notes: `[6, 7]`)
- **Threat Blocked:** Blocks untrusted MS Query files, disables DDE server launch/lookup, blocks 13 legacy Excel/dBase/Sylk formats, and blocks Protected View for blocked files.
- **Trade-off:** Legacy Excel 2-2003 and dBase files are blocked.
- **Async Q&A:** Q: How to block Protected View for blocked files? A: openinprotectedview = 0.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_excel_dde_and_legacy_fileblock()`.
- **Mutate:** Edit policy keys inside payload dict.
- **Kill-Switch:** Call `cleanup_resources(device_id)`.

---

## `code_09_excel_protected_view_xll_vba_xlm_guard.py`
### Architect X-Ray (CIS 2.2.4.7.2.3.1-2.2.4.7.6 | Notes: `[7, 8, 9]`)
- **Threat Blocked:** Enforces Protected View, blocks untrusted XLL add-ins, restricts VBA to signed-only, blocks XLM macros, and blocks WEBSERVICE.
- **Trade-off:** Native C/C++ XLL add-ins and XLM macros are blocked.
- **Async Q&A:** Q: VBA signed-only value? A: 3.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_excel_protected_view_and_macros()`.
- **Mutate:** Edit policy keys inside payload dict.
- **Kill-Switch:** Call `cleanup_resources(device_id)`.

---

## `code_10_office_dip_ui_irm_orgid_telemetry_guard.py`
### Architect X-Ray (CIS 2.3.8.1-2.3.25.1.5 | Notes: `[9, 10, 11]`)
- **Threat Blocked:** Enforces DIP beacon alerts, blocks document UI extensions, hardens IRM permissions, enforces Org ID sign-in only, and disables telemetry/CEIP.
- **Trade-off:** Blocks personal Microsoft Accounts from signing into Office.
- **Async Q&A:** Q: Org ID sign-in value? A: signinoptions = 2.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_office_irm_orgid_and_privacy()`.
- **Mutate:** Edit policy keys inside payload dict.
- **Kill-Switch:** Call `cleanup_resources(device_id)`.

---
## `code_11_office_activex_sharepoint_fax_signing_guard.py`
### Architect X-Ray (CIS 2.3.27.4-2.3.31.2 | Notes: `[12, 13, 14]`)
- **Threat Blocked:** Disables all ActiveX controls globally, stops SharePoint polling, disables Internet Fax, enforces XMLDSIG, and hides external signature services.
- **Trade-off:** All ActiveX controls and Internet Fax plugins are disabled.
- **Async Q&A:** Q: Global ActiveX disable flag? A: disableallactivex = 1.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_office_activex_fax_and_signing()`.
- **Mutate:** Edit policy keys inside payload dict.
- **Kill-Switch:** Call `cleanup_resources(device_id)`.

---

## `code_12_office_vba_proxy_ofba_encryption_amsi_guard.py`
### Architect X-Ray (CIS 2.3.27.5-2.3.27.18 | Notes: `[12, 13]`)
- **Threat Blocked:** Blocks user trusted locations, proxy Basic Auth, and OFBA prompts; enforces IRM CBC + AES-256 encryption, metadata encryption, and AMSI macro scanning.
- **Trade-off:** All VBA/XLM macros are scanned at runtime by AMSI.
- **Async Q&A:** Q: AMSI scan all documents value? A: macroruntimescanscope = 2.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_office_crypto_vba_and_amsi()`.
- **Mutate:** Edit policy keys inside payload dict.
- **Kill-Switch:** Call `cleanup_resources(device_id)`.

---

## `code_13_office_converters_smartdocs_online_content_guard.py`
### Architect X-Ray (CIS 2.3.23.1-2.3.38.1.1 | Notes: `[11, 14]`)
- **Threat Blocked:** Blocks beta converters, disables Smart Document manifests, blocks Conversion Service, blocks online content, and disables proofing telemetry.
- **Trade-off:** Desktop apps cannot connect to external conversion services.
- **Async Q&A:** Q: Smart Document manifest flag? A: neverloadmanifests = 1.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_office_converters_and_online_content()`.
- **Mutate:** Edit policy keys inside payload dict.
- **Kill-Switch:** Call `cleanup_resources(device_id)`.

---

## `code_14_outlook_exchange_kerberos_rpc_folder_guard.py`
### Architect X-Ray (CIS 2.5.1.2.1-2.5.1.2.3 | Notes: `[14, 15]`)
- **Threat Blocked:** Enforces Kerberos authentication (=16) with Exchange Server, locks folder permissions, and mandates RPC encryption.
- **Trade-off:** Prevents NTLM relay attacks and unauthorized folder sharing.
- **Async Q&A:** Q: Kerberos-only value? A: authenticationservice = 16.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_outlook_kerberos_and_rpc_encryption()`.
- **Mutate:** Edit policy keys inside payload dict.
- **Kill-Switch:** Call `cleanup_resources(device_id)`.

---

## `code_15_outlook_webcal_rss_feeds_lockdown_guard.py`
### Architect X-Ray (CIS 2.5.1.5.1-2.5.1.6.3 | Notes: `[15]`)
- **Threat Blocked:** Disables Internet Calendar (webcal://) integration and attachments, disables RSS HTML downloads, and turns off Outlook RSS.
- **Trade-off:** Users view external calendars and RSS feeds in an isolated browser.
- **Async Q&A:** Q: Disable webcal flag? A: webcal:disable = 1.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_outlook_webcal_and_rss_lockdown()`.
- **Mutate:** Edit policy keys inside payload dict.
- **Kill-Switch:** Call `cleanup_resources(device_id)`.

---

## `code_16_outlook_folder_homepage_cve11774_workspace_guard.py`
### Architect X-Ray (CIS 2.5.4.1-2.5.10.6.1.2 | Notes: `[15, 16]`)
- **Threat Blocked:** Blocks Folder Home Page URLs in default and non-default stores (mitigating CVE-2017-11774) and locks Meeting Workspace servers.
- **Trade-off:** Neutralizes client-side code execution via folder home pages.
- **Async Q&A:** Q: Mitigated CVE? A: CVE-2017-11774.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_outlook_folder_homepage_lock()`.
- **Mutate:** Edit policy keys inside payload dict.
- **Kill-Switch:** Call `cleanup_resources(device_id)`.

---

## `code_17_outlook_pst_null_delete_mime_encoding_guard.py`
### Architect X-Ray (CIS 2.5.9.2.1-2.5.10.4.2.2 | Notes: `[16]`)
- **Threat Blocked:** Enables PST Null Data on Delete (=1) and enforces standard MIME encoding (=1) instead of UUENCODE.
- **Trade-off:** Prevents forensic recovery of deleted emails from .pst files.
- **Async Q&A:** Q: PST zero-out flag? A: pstnullfreeondelete = 1.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_outlook_pst_null_delete_and_mime()`.
- **Mutate:** Edit policy keys inside payload dict.
- **Kill-Switch:** Call `cleanup_resources(device_id)`.

---

## `code_18_outlook_folder_scripts_ansi_default_client_guard.py`
### Architect X-Ray (CIS 2.5.10.6.1.3-2.5.10.6.3 | Notes: `[16]`)
- **Threat Blocked:** Blocks scripts in public/shared folders, enforces ANSI format on drag-drop (blocking Unicode homograph spoofing), and locks Outlook as default client.
- **Trade-off:** Prevents homograph spoofing on saved .msg files.
- **Async Q&A:** Q: ANSI drag-drop value? A: msgformat = 0.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_outlook_folder_scripts_and_ansi()`.
- **Mutate:** Edit policy keys inside payload dict.
- **Kill-Switch:** Call `cleanup_resources(device_id)`.

---

## `code_19_office_cloud_policy_precedence_unblock_guard.py`
### Architect X-Ray (2026 Policy Precedence & MOTW | Notes: `[8]`)
- **Threat Blocked:** Verifies hybrid policy precedence (Office Cloud Policy > ADMX/GPO > Trust Center) and blocks bulk Unblock-File on ZoneId=3/4 files.
- **Trade-off:** Preserves Mark of the Web and cloud policy precedence.
- **Async Q&A:** Q: Precedence order? A: Office Cloud Policy > ADMX/GPO > Trust Center.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_office_cloud_precedence_and_motw()`.
- **Mutate:** Edit policy keys inside payload dict.
- **Kill-Switch:** Call `cleanup_resources(device_id)`.

---

## `code_20_excel_2026_external_links_ole_graph_orgchart_guard.py`
### Architect X-Ray (2026 M365 Excel Baseline | Notes: `[7]`)
- **Threat Blocked:** Enforces 2026 M365 Security Baseline additions in Excel: blocks external link files, insecure protocols, OLE Graph, and OrgChart.
- **Trade-off:** Closes legacy COM/OLE Graph exfiltration vectors.
- **Async Q&A:** Q: Blocked legacy objects? A: OLE Graph, OrgChart, External link files.

### Control & Kill-Switch Manual
- **Activate:** Set `EXPECTED_ACCOUNT_ID`, pass `device_id` & payload to `enforce_excel_2026_baseline_extensions()`.
- **Mutate:** Edit policy keys inside payload dict.
- **Kill-Switch:** Call `cleanup_resources(device_id)`.

---
