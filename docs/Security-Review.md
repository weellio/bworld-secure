# Security Review: Bworld Secure

| | |
|---|---|
| Tool | Bworld Secure, a read-only vulnerability dashboard |
| Runs on | <SCCM server>, as <DOMAIN\run account> |
| Prepared by | <your name> |
| Date | <date> |

## Summary

- Bworld Secure only reads data. It cannot change SCCM, Intune, Defender or any device.
- It opens no network port. Its page answers only on the server itself (`localhost`).
- It installs nothing and deploys nothing. "Get the fix" shows download links and install steps; a person decides what to run.
- It sends no data out. Outbound traffic is downloads of public vulnerability feeds and reads from our own Microsoft tenant.
- Secrets are encrypted so that only the run account can read them.
- The program folder is locked to SYSTEM, Administrators and the run account.
- It is PowerShell 5.1 with no installs, no modules and no third-party code. The full source is in the folder and can be reviewed.

## What it reads, and with what access

| System | Access | Notes |
|---|---|---|
| SCCM site database `<CM_XXX>` | `db_datareader` (or SELECT on 20 views and tables, see below) | SELECT queries only. Queries are fixed text. Values go in as parameters. There are two exceptions, and both use values that SCCM itself returned. Numeric update IDs are checked to be digits and placed in the query. The name of the table that holds update file names is read from the database's list of columns, checked to be letters, digits and underscores, and placed in the query in brackets. |
| CM_SysSupport database (optional, often TOOLS) | `db_datareader`, or SELECT on `v_SCCM_ComputerUserOwner` and `v_SCCM_Users` | Off unless the database name is set. SELECT only. The name must be letters, digits, - and _, and is quoted in the query. |
| Microsoft Graph (Intune) | Application permissions: DeviceManagementManagedDevices.Read.All, DeviceManagementApps.Read.All, User.Read.All (optional), DeviceManagementConfiguration.Read.All (optional, for update rings) | Read only. No delegated permissions. |
| Defender for Endpoint API | Application permissions: Machine.Read.All, Vulnerability.Read.All, Software.Read.All | Read only. |
| Public feeds | None | CISA KEV, Microsoft MSRC, NIST NVD, FIRST EPSS. Downloads only. |

Full details and the grant steps are in `Permission-Request.md`.

## Network

| Direction | What | Controls |
|---|---|---|
| Inbound | None | The web listener is bound to `localhost` and `127.0.0.1` only. The code also rejects any request that does not come from this computer. No firewall rule is added. |
| Outbound HTTPS 443 | 8 named hosts (feeds, Microsoft sign-in, Graph, Defender API, Azure blob for report exports) | TLS 1.2. Certificate checks are never turned off. Proxy supported. |
| Outbound HTTPS 443, only on request | `api.github.com` and `codeload.github.com`, when the update source is GitHub | Only when an administrator presses **Check for update** or **Update now**. Not used when updates come from a file share. |
| Outbound SMTP, only if turned on | <SCCM server> to the mail server set in **Settings > Email summary** (usually an internal relay, port 25 or 587) | Off by default. TLS on by default. The email holds CVE IDs, titles and counts, no device or user names. |
| Outbound SQL | <SCCM server> to <SQL server>, TCP 1433 | Windows sign-in (Kerberos). The connection is encrypted by default, and the SQL server certificate is checked. |

## The local web page

The page is served by a small web server built into the script. It is protected against these attacks:

| Threat | Control |
|---|---|
| Access from another computer | Listener bound to the loopback address. Each request is also checked for a loopback source address. |
| A malicious website opened in a browser on the server, reading the results | Every response carries `Cross-Origin-Resource-Policy: same-origin`. Requests that the browser marks as coming from another site (`Sec-Fetch-Site`) or with a foreign `Origin` are refused. |
| A malicious website triggering actions (cross-site request forgery) | Actions accept POST only, with a custom header (`X-BworldSecure: 1`) that other sites cannot send without the browser's permission check, which this server never grants. |
| DNS rebinding | Requests whose host name is not `localhost` or `127.0.0.1` are refused. |
| Script injection from feed text, device names or app names | All text is HTML-escaped. A strict Content Security Policy (`script-src 'self'`) blocks inline script as a second layer. |
| Clickjacking | `X-Frame-Options: DENY` and `frame-ancestors 'none'`. |
| Reading other files on the server | The server serves only a fixed list of files. There is no file browsing and no path from the URL to the disk. |
| Formulas hidden in names in CSV exports | Values that start with `=`, `+`, `-` or `@` are prefixed so Excel shows them as text. |
| Bad settings | Every setting is checked for type, range or allowed values. Request bodies are limited to 1 MB. |
| A damaged or broken update | Updates run only from the Settings button, never on a schedule. Every script in the update is parsed first; one error stops the update with no change. The old files are copied to `data\update\` first, and **Go back** restores them. A run in progress blocks the update. `config.json` and `data\` are never touched. |

## Secrets

| Item | How it is kept |
|---|---|
| Entra client secret, SQL password (if used), NVD API key, GitHub token (if used), mail password (if used) | Encrypted with Windows DPAPI in user scope. Only the run account can decrypt them. They are never sent back to the page and never written to logs. |
| `config.json` | Access limited to SYSTEM, Administrators and the run account. |
| Certificate sign-in | Preferred over a client secret. The private key stays in the run account's certificate store. |
| Windows password for the scheduled run, or for running without a window | Passed once to Task Scheduler, which stores it. Bworld Secure does not keep it. |

## Scheduled tasks

Both tasks are optional, are created only from the Settings page, and run as the administrator's own account with limited rights.

| Task | What it runs | When |
|---|---|---|
| `Bworld Secure - Collect` | `Collect.ps1`, one data collection | Once a day, or every 1 to 12 hours |
| `Bworld Secure - Page` | `Serve.ps1`, the local page, with no window | At sign-in, or with the server when a password is given |

The page task changes nothing about who can reach the page. It still listens on localhost only.

## Compiled helper

A run compiles two small C# helpers with `Add-Type`. The source of both is in the scripts and can be read there.

- `lib\Common.ps1`: about 80 lines that turn data into JSON text. It opens no files and no network connections.
- `lib\Intune.ps1`: about 90 lines that read the Intune app inventory file, which Bworld Secure downloaded into `data\cache`. It reads that one file and opens no network connections.

Where `Add-Type` is blocked, for example in Constrained Language Mode, Bworld Secure uses its PowerShell code for both. The run is slower and the result is the same.

## Data at rest

- Results (device names, users, installed software, findings) are kept in the `data` folder on the SCCM server. With the CM_SysSupport views or Intune user details turned on, they also hold each owner's name, department, office, job title and manager.
- On start, Bworld Secure locks its whole folder to SYSTEM, Administrators and the run account. This keeps other users from reading results or editing the scripts that the daily run executes.
- Logs keep 30 runs and contain no secrets.
- Accepted risks (`data\accepted.json`) record who accepted each one, the reason and the end date. Only administrators of this page can add or remove them, and each change is written to the log.
- Exports (CSV, HTML report, PDF) contain the same data and should be handled as internal data.
- **Read-only copy (off by default).** When an administrator turns it on, each run writes the page and the results file to one folder, usually a file share. The copy holds the same device and user data as the results. It holds no settings, secrets or logs. Access is controlled only by the rights on that folder and share, so the folder owner decides who can read it. Bworld Secure checks the path, refuses the program folder, refuses a folder that already has other files, and writes only its own files. Demo results are never copied.

## Detection scripts

Each CVE page offers a PowerShell script that checks named computers for that CVE.

- The script runs on the administrator's own computer, as that administrator. Bworld Secure itself connects to no endpoint.
- It only reads: the Windows build, the installed programs list and the installed updates. It changes nothing on the target.
- It connects with PowerShell remoting (WinRM), or WMI when WinRM is off. Both need administrator rights on the target, which the SCCM admin team already has.
- The script is plain text. It can be read before it runs, and the rules sit in one block of data at the top.

## Remaining risks and options

| Risk | Level | Option |
|---|---|---|
| `db_datareader` allows reading every table in the SCCM database, not just the 20 objects used. | Low | Grant SELECT on those 20 objects only. The T-SQL is in `Permission-Request.md`. |
| Anyone with the Entra app credential can read Intune and Defender data for the whole tenant. | Medium | Use a certificate, set expiry to 12 months or less, and add a Conditional Access policy for workload identities if licensed. |
| The scripts are not code-signed by default. The daily run uses `-ExecutionPolicy Bypass`. | Low | The folder lock stops other users from editing them. To meet a signed-scripts policy, enter an internal code-signing certificate in **Settings > Updates**. Bworld Secure signs every script, and signs again after each update. |
| An accepted risk hides a real exposure from counts and the report. | Low | Each one needs a reason and ends within one year. The report lists every accepted risk with who accepted it. |
| The results file is a map of where we are vulnerable. | Medium | Folder lock (above). Run Bworld Secure only on the SCCM server. Treat exports as internal. |
| Whoever can change the update source can change the code that runs here, once an administrator presses **Update now**. | Low | Use a file share that only the SCCM admin team can write to, or the private GitHub repository with a read-only token. Review what changed before you press the button. From GitHub, updates install published releases by default. The log records the commit and the SHA-256 of the zip file. This record shows which code was installed. It does not protect against a taken-over GitHub account. For that, review the release and sign the scripts with your own certificate. |
| The read-only copy puts the results on a file share. | Medium, when turned on | Leave it off, or limit read access on the share to the people who may see device and user names. Review that access like any other internal report share. |
| A local administrator on the server can read everything. | Accepted | The same administrators already control SCCM. |
| Not yet tested against our live SCCM, Intune and Defender. | n/a | Run the first-run checklist under change control before relying on the numbers. |

## Checks done

- 118 unit checks pass (matching logic, JSON, secret encryption, the cleaned run log, the read-only copy, update settings).
- Web server checks:
  - Requests marked as from other sites are refused with 403.
  - A foreign host name (DNS rebinding) is refused with 403.
  - GET and OPTIONS requests to action endpoints are refused with 405.
  - A POST without the app header is refused with 400.
  - `../` paths and `config.json` are not served.
  - Security headers are present on every response.
  - These checks are in `tests\Browser-Tests.py` and run on GitHub for every change.
- Browser check: every page and export works with the protections on, with no console errors.
- Update checks (25):
  - An update with a script error is refused, with no change.
  - Updates from a folder and from a zip keep `config.json` and restart on the new version.
  - **Go back** restores the previous version.
  - GET and header-less POST to the update endpoints are refused.
