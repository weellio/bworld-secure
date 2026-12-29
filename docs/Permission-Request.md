# Permission Request: Bworld Secure

Bworld Secure is a read-only vulnerability dashboard that runs on <SCCM server>. It needs the access below. All access is read-only. Nothing here lets Bworld Secure change devices, SCCM, Intune or Defender.

| Team | What is needed | Section |
|---|---|---|
| SQL DBA | Read access to the SCCM site database | 1 |
| Entra / Azure admin | One app registration with read-only API permissions | 2 |
| Network / firewall | Outbound HTTPS from the SCCM server | 3 |

Requested by: <your name>, <date>. Change request: <change number>.

---

## 1. SQL DBA: read access to the SCCM site database

**What:** db_datareader on the SCCM site database <CM_XXX> on <SQL server> for <run account>.

**Why:** Bworld Secure runs SELECT queries on SCCM views to read devices, installed software and missing updates. It never writes to the database.

**Views read:** `v_R_System` (including `BuildExt`, the build with the patch level, and `AADDeviceID`, the Entra device ID), `v_GS_PC_BIOS`, `v_CH_ClientSummary`, `v_GS_OPERATING_SYSTEM`, `v_GS_COMPUTER_SYSTEM`, `v_GS_ADD_REMOVE_PROGRAMS`, `v_GS_ADD_REMOVE_PROGRAMS_64`, `v_GS_INSTALLED_SOFTWARE`, `v_UpdateComplianceStatus`, `v_UpdateInfo`, `v_FullCollectionMembership`, `v_Collection`, `v_RA_System_SystemOUName`, `v_UsersPrimaryMachines`, `v_R_User`, `v_UpdateContents`, `v_CIAssignment`, `v_CIAssignmentToCI`, `v_StateNames`, `v_CIRelation`, `v_UpdateScanStatus`, `v_CombinedDeviceResources`, `v_GS_LOGICAL_DISK`, and the table `CI_ContentFiles`. `CI_ContentFiles` gives the download links of update files ("Get the fix"). Some SCCM versions keep those file names in another table or view. Bworld Secure reads the database's list of columns (`INFORMATION_SCHEMA.COLUMNS`) to find it. With the 24 grants below, it uses `CI_ContentFiles` only. The three `v_CI...` and `v_StateNames` views give the deployment status of each update. `v_CIRelation` says which update replaces another, so a failed install of a replaced update can be told apart from a device without the fix. `v_UpdateScanStatus`, `v_CombinedDeviceResources` and `v_GS_LOGICAL_DISK` say why a device does not take an update: the update scan fails, a restart is waiting, or the disk is full.

**Network:** TCP 1433 (or the instance port) from <SCCM server> to <SQL server>. This is usually open already, because SCCM uses the same path.

**Encryption:** Bworld Secure encrypts the SQL connection and checks the SQL server certificate. If the SQL server uses a self-signed certificate, the connection test fails with "certificate is not trusted". Either install a certificate that <SCCM server> trusts, or agree that Bworld Secure may skip the certificate check (the connection stays encrypted).

**Load:** a few read queries per run, about 5,000 devices, once a day outside business hours.

**Optional, CM_SysSupport views:** if **CM_SysSupport database** is filled in, Bworld Secure also reads `v_SCCM_ComputerUserOwner` and `v_SCCM_Users` in that database (often TOOLS) on the same SQL server. It needs db_datareader on that database, or SELECT on those two views. They add the owner, department, office, job title and manager of each device.

### T-SQL

Replace `<DOMAIN\run account>` and `<CM_XXX>` before running.

```sql
-- 1. Create a Windows login for the run account (skip if it already exists)
USE [master];
IF NOT EXISTS (SELECT 1 FROM sys.server_principals WHERE name = N'<DOMAIN\run account>')
    CREATE LOGIN [<DOMAIN\run account>] FROM WINDOWS WITH DEFAULT_DATABASE = [<CM_XXX>];
GO

-- 2. Create a database user and give it read-only access
USE [<CM_XXX>];
IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'<DOMAIN\run account>')
    CREATE USER [<DOMAIN\run account>] FOR LOGIN [<DOMAIN\run account>];
ALTER ROLE [db_datareader] ADD MEMBER [<DOMAIN\run account>];
GO

-- 2b. Tighter option: instead of db_datareader, grant SELECT on these 20 objects only.
--     Use this block in place of the ALTER ROLE line above.
-- GRANT SELECT ON dbo.v_R_System TO [<DOMAIN\run account>];
-- GRANT SELECT ON dbo.v_GS_PC_BIOS TO [<DOMAIN\run account>];
-- GRANT SELECT ON dbo.v_CH_ClientSummary TO [<DOMAIN\run account>];
-- GRANT SELECT ON dbo.v_GS_OPERATING_SYSTEM TO [<DOMAIN\run account>];
-- GRANT SELECT ON dbo.v_GS_COMPUTER_SYSTEM TO [<DOMAIN\run account>];
-- GRANT SELECT ON dbo.v_GS_ADD_REMOVE_PROGRAMS TO [<DOMAIN\run account>];
-- GRANT SELECT ON dbo.v_GS_ADD_REMOVE_PROGRAMS_64 TO [<DOMAIN\run account>];
-- GRANT SELECT ON dbo.v_GS_INSTALLED_SOFTWARE TO [<DOMAIN\run account>];
-- GRANT SELECT ON dbo.v_UpdateComplianceStatus TO [<DOMAIN\run account>];
-- GRANT SELECT ON dbo.v_UpdateInfo TO [<DOMAIN\run account>];
-- GRANT SELECT ON dbo.v_FullCollectionMembership TO [<DOMAIN\run account>];
-- GRANT SELECT ON dbo.v_Collection TO [<DOMAIN\run account>];
-- GRANT SELECT ON dbo.v_RA_System_SystemOUName TO [<DOMAIN\run account>];
-- GRANT SELECT ON dbo.v_UsersPrimaryMachines TO [<DOMAIN\run account>];
-- GRANT SELECT ON dbo.v_R_User TO [<DOMAIN\run account>];
-- GRANT SELECT ON dbo.v_UpdateContents TO [<DOMAIN\run account>];
-- GRANT SELECT ON dbo.CI_ContentFiles TO [<DOMAIN\run account>];
-- GRANT SELECT ON dbo.v_CIAssignment TO [<DOMAIN\run account>];
-- GRANT SELECT ON dbo.v_CIAssignmentToCI TO [<DOMAIN\run account>];
-- GRANT SELECT ON dbo.v_StateNames TO [<DOMAIN\run account>];
-- GRANT SELECT ON dbo.v_CIRelation TO [<DOMAIN\run account>];
-- GRANT SELECT ON dbo.v_UpdateScanStatus TO [<DOMAIN\run account>];
-- GRANT SELECT ON dbo.v_CombinedDeviceResources TO [<DOMAIN\run account>];
-- GRANT SELECT ON dbo.v_GS_LOGICAL_DISK TO [<DOMAIN\run account>];
GO

-- 3. Check
USE [<CM_XXX>];
SELECT dp.name AS member, r.name AS role
FROM sys.database_role_members m
JOIN sys.database_principals r  ON r.principal_id  = m.role_principal_id
JOIN sys.database_principals dp ON dp.principal_id = m.member_principal_id
WHERE dp.name = N'<DOMAIN\run account>';
GO
```

### Rollback

```sql
USE [<CM_XXX>];
ALTER ROLE [db_datareader] DROP MEMBER [<DOMAIN\run account>];
DROP USER [<DOMAIN\run account>];
GO
-- Only if the login was created for Bworld Secure:
USE [master];
DROP LOGIN [<DOMAIN\run account>];
GO
```

---

## 2. Entra / Azure admin: app registration

**What:** one single-tenant app registration with read-only application permissions for Microsoft Graph (Intune) and the Defender for Endpoint API, with admin consent.

**Why:** Bworld Secure reads Intune devices and installed apps, and Defender's vulnerability findings. It runs unattended, so it uses application permissions, not a user sign-in.

The **Help** tab of Bworld Secure writes this section for you. Tick what you will use, and it lists only the permissions for those choices.

### Steps

1. Go to **Entra admin center > Applications > App registrations > New registration**.
2. Name: `Bworld Secure (read-only)`.
3. Supported account types: **Accounts in this organizational directory only** (single tenant).
4. Redirect URI: leave blank.
5. Select **Register**.
6. On the **Overview** page, note the **Application (client) ID** and the **Directory (tenant) ID**. Send both to <your name>.
7. Go to **API permissions > Add a permission** and add the application permissions in the table below.
8. Select **Grant admin consent for <tenant name>**. Every permission must show "Granted".
9. Add a credential. A certificate is preferred (see below). A client secret is the alternative.

### API permissions (all type: Application)

| API | Permission | Why |
|---|---|---|
| Microsoft Graph | DeviceManagementManagedDevices.Read.All | Read Intune managed devices (name, OS version, last sync, compliance) |
| Microsoft Graph | DeviceManagementApps.Read.All | Read installed (detected) apps from the Intune app inventory report |
| Microsoft Graph | User.Read.All | Optional. Read the name, job title, department and office of each device's primary user |
| Microsoft Graph | DeviceManagementConfiguration.Read.All | Optional. Read Windows update rings and which devices each ring reports on. Only needed for **Read update rings**. |
| WindowsDefenderATP | Machine.Read.All | Read Defender device list |
| WindowsDefenderATP | Vulnerability.Read.All | Read Defender vulnerability findings per device |
| WindowsDefenderATP | Software.Read.All | Read Defender software inventory |

To find WindowsDefenderATP: **Add a permission > APIs my organization uses**, then search for `WindowsDefenderATP`.

No permission allows changes. No delegated permissions are needed.

App inventory note: Bworld Secure first asks Intune for its app inventory report export. Some tenants refuse that export to read-only apps. Bworld Secure then reads the same data app by app through the read-only `detectedApps` API. This is slower but needs no extra permission.

### Credential option A: certificate (preferred)

Run on <SCCM server> in an elevated Windows PowerShell window. This creates the certificate in the local machine store and exports only the public key.

```powershell
$cert = New-SelfSignedCertificate `
    -Subject 'CN=BworldSecure' `
    -CertStoreLocation 'Cert:\LocalMachine\My' `
    -KeyExportPolicy NonExportable `
    -KeySpec Signature `
    -KeyLength 2048 `
    -KeyAlgorithm RSA `
    -HashAlgorithm SHA256 `
    -NotAfter (Get-Date).AddYears(2)

Export-Certificate -Cert $cert -FilePath 'C:\Temp\BworldSecure.cer' | Out-Null
$cert.Thumbprint   # give this to <your name> for Bworld Secure Settings
```

Then:

1. In the app registration, go to **Certificates & secrets > Certificates > Upload certificate**.
2. Upload `C:\Temp\BworldSecure.cer`. This file holds the public key only.
3. Note the expiry date in the change record.

Notes:

- The private key stays on <SCCM server> and cannot be exported.
- If Bworld Secure runs as a named account and not as an administrator, give <run account> read access to the private key. In `certlm.msc`, right-click the certificate, choose **All Tasks > Manage Private Keys**, and add the account with Read. You can also create the certificate in that account's `Cert:\CurrentUser\My` store.

### Credential option B: client secret

1. In the app registration, go to **Certificates & secrets > Client secrets > New client secret**.
2. Set an expiry of 12 months or less.
3. Copy the secret **Value** once and pass it to <your name> through a secure channel.
4. Note the expiry date in the change record.

Bworld Secure stores the secret encrypted with Windows DPAPI in a file only administrators can read.

### Rollback

Delete the app registration, or remove its certificate or secret. Optionally delete the `CN=BworldSecure` certificate from `Cert:\LocalMachine\My` on <SCCM server>.

---

## 3. Network / firewall team: outbound HTTPS

**What:** outbound HTTPS (TCP 443) from <SCCM server> to the hosts below. No inbound rules are needed. The Bworld Secure page only answers on localhost.

| Host | Owner | Used for |
|---|---|---|
| www.cisa.gov | CISA | Known Exploited Vulnerabilities list |
| api.msrc.microsoft.com | Microsoft | Monthly security update data (CVE, KB, fixed build) |
| services.nvd.nist.gov | NIST | NVD CVE data and affected product versions |
| epss.empiricalsecurity.com | FIRST EPSS | Daily exploit likelihood scores |
| github.com | GitHub (CVE Program repository) | Daily CVE.org file: product and versions of new CVEs. Can be switched off in Settings > General |
| release-assets.githubusercontent.com | GitHub | GitHub sends the download of that daily file to this host |
| endoflife.date | endoflife.date (public list, kept by volunteers) | End of support dates of Windows versions and server software. The same 19 products on every server, once a week. Can be switched off in Settings > General |
| login.microsoftonline.com | Microsoft | Entra sign-in for the app registration |
| graph.microsoft.com | Microsoft | Intune devices and app inventory |
| api.securitycenter.microsoft.com | Microsoft | Defender devices, vulnerabilities and software |
| *.blob.core.windows.net | Microsoft | Download of Intune and Defender report exports (time-limited SAS links) |
| api.anthropic.com, or the AI address you set | Anthropic, or your AI provider | Only when **Settings > AI help** is on and that provider is picked. Public CVE facts go out, and a plan or runbook comes back. Not needed for a local model |

If the server uses a proxy, Bworld Secure can use it. Enter the proxy address in **Settings > General**.

**Volume:** about 60 MB of downloads per run, plus the Intune and Defender exports. One run per day.

### Optional: NVD API key

A free NVD API key makes NVD downloads faster. Request one at <https://nvd.nist.gov/developers/request-an-api-key>, then enter it in **Settings > General**.
