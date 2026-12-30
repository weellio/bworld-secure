# Security Review: Bworld Secure

| | |
|---|---|
| Tool | Bworld Secure, a read-only vulnerability dashboard |
| Runs on | <SCCM server>, as <DOMAIN\run account> |
| Prepared by | <your name> |
| Date | <date> |

## Summary

- Bworld Secure only reads data. It cannot change SCCM, Intune, Defender or any device.
- It opens no network port by default. Its page answers only on the server itself (`localhost`).
- An optional live check connects from the server to devices that an administrator picks, and only reads. It is off by default. See **Optional live check** below.
- Optional custom checks use the same connection for questions that an administrator writes. See **Optional custom checks** below.
- An optional read-only API can answer other tools. It is off by default, and it answers other computers only after an administrator turns that on. See **Optional API** below.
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
| Public feeds | None | CISA KEV, Microsoft MSRC, NIST NVD, CVE.org (daily file on GitHub), FIRST EPSS. Downloads only. Nothing about your devices is sent. |

Full details and the grant steps are in `Permission-Request.md`.

## Network

| Direction | What | Controls |
|---|---|---|
| Inbound | None | The web listener is bound to `localhost` and `127.0.0.1` only. The code also rejects any request that does not come from this computer. No firewall rule is added. |
| Inbound HTTPS, only if turned on | Other computers to <SCCM server>, TCP 5529 (the port can be changed) | Off by default. Needs two settings and a one-time setup with administrator rights. Read-only, a key for each caller, optional list of allowed addresses. The setup adds one firewall rule, "Bworld Secure API". |
| Outbound HTTPS 443 | 11 named hosts (feeds, Microsoft sign-in, Graph, Defender API, Azure blob for report exports). Two of them, `github.com` and `release-assets.githubusercontent.com`, carry the CVE.org daily file and are not used when that setting is off. One, `endoflife.date`, gives end of support dates: the request names one of 19 fixed products and nothing from your inventory, and it is not used when that setting is off | TLS 1.2. Certificate checks are never turned off. Proxy supported. |
| Nothing is sent to GitHub by the server | **Report on GitHub** only opens `github.com` in the administrator's own browser, with a short text in the address: counts, public product names, warnings and step times from the cleaned log. | The administrator reads the text on GitHub and decides to post it. No token is stored. |
| Outbound HTTPS 443, only on request | `api.github.com` and `codeload.github.com`, when the update source is GitHub | Only when an administrator presses **Check for update** or **Update now**. Not used when updates come from a file share. |
| Outbound SMTP, only if turned on | <SCCM server> to the mail server set in **Settings > Email summary** (usually an internal relay, port 25 or 587) | Off by default. TLS on by default. The email holds CVE IDs, titles and counts, no device or user names. |
| Outbound to devices, only if turned on and only when an administrator starts a check | <SCCM server> to the picked devices: ICMP echo, TCP 135 and the dynamic RPC ports (WMI over DCOM) | Off by default. Windows sign-in (Kerberos or NTLM) as the run account, with packet privacy (encrypted). Read-only queries. A limit on list size and on devices asked at once. |
| Outbound SQL | <SCCM server> to <SQL server>, TCP 1433 | Windows sign-in (Kerberos). The connection is encrypted by default, and the SQL server certificate is checked. |

## The local web page

The page is served by a small web server built into the script. It is protected against these attacks:

| Threat | Control |
|---|---|
| Access from another computer | Listener bound to the loopback address. Each request is also checked for a loopback source address. |
| Another account on the server using the page, its settings or a saved AI key | Windows sign-in (Negotiate, NTLM on loopback) is required for every request, on by default. The account that runs Bworld Secure is an administrator. Members of one optional Windows group are administrators too. Members of a second optional group are viewers: GET requests for the page, the results and the lists only. Every other account gets 403. Bworld Secure stores no accounts and no passwords. The role is checked on the server for each request; the page only hides what a viewer cannot use. |
| A malicious website opened in a browser on the server, reading the results | Every response carries `Cross-Origin-Resource-Policy: same-origin`. Requests that the browser marks as coming from another site (`Sec-Fetch-Site`) or with a foreign `Origin` are refused. |
| A malicious website triggering actions (cross-site request forgery) | Actions accept POST only, with a custom header (`X-BworldSecure: 1`) that other sites cannot send without the browser's permission check, which this server never grants. |
| DNS rebinding | Requests whose host name is not `localhost` or `127.0.0.1` are refused. |
| Script injection from feed text, device names or app names | All text is HTML-escaped. A strict Content Security Policy (`script-src 'self'`) blocks inline script as a second layer. |
| Clickjacking | `X-Frame-Options: DENY` and `frame-ancestors 'none'`. |
| Reading other files on the server | The server serves only a fixed list of files. There is no file browsing and no path from the URL to the disk. |
| Formulas hidden in names in CSV exports | Values that start with `=`, `+`, `-` or `@` are prefixed so Excel shows them as text. |
| Bad settings | Every setting is checked for type, range or allowed values. Request bodies are limited to 1 MB. |
| A damaged or broken update | Updates run only from the Settings button, never on a schedule. Every script in the update is parsed first; one error stops the update with no change. The old files are copied to `data\update\` first, and **Go back** restores them. A run in progress blocks the update. `config.json` and `data\` are never touched. |

## Optional live check

The live check asks devices directly, to verify the inventory. It is off by default and runs only when an administrator selects **Check live** on a list.

| Control | Detail |
|---|---|
| What it reads | `Win32_OperatingSystem` (name, version, last restart), `Win32_QuickFixEngineering` (installed updates), and through `StdRegProv` the Windows build revision and the names and versions under the two `Uninstall` registry keys. For a waiting restart: whether the `RebootPending` key of Component Based Servicing and the `RebootRequired` key of Windows Update exist, and the answer of `CCM_ClientUtilities.DetermineIfRebootPending` where there is an SCCM client. |
| What it changes | Nothing. The code calls only read methods (`GetDWORDValue`, `GetStringValue`, `EnumKey`, `DetermineIfRebootPending`). It starts no process and no service on a device, and it copies no file to a device. A unit check guards this. |
| Which devices | Only devices that are in the results, and only names that are valid computer names. A name from the page is checked against the results on the server before anything is contacted. |
| Identity | The account that runs Bworld Secure. No password is entered or stored for it. That account needs administrator rights on the devices. |
| Limits | 500 devices in one check and 30 at once by default. One check at a time. A device that does not finish within 4 minutes is dropped. |
| Who can start it | Only the page on the server itself. The API and MCP address cannot start it. |
| Result | `data\livescan.json` holds the last result: device names, builds and program versions. It is covered by the folder lock. |

## Optional custom checks

Custom checks let an administrator ask devices a question of their own. They use the same switch as the live check, so they are off by default.

| Control | Detail |
|---|---|
| What a check can read | One registry value or key under `HKEY_LOCAL_MACHINE` or `HKEY_USERS`. The version, size and date of one file. One service. Named properties of one WMI class. Events of one classic event log. The last lines of one text file. |
| What it changes | Nothing. The code calls `EnumValues` and the `Get...Value` methods of `StdRegProv`, runs `SELECT` queries, and opens a file for reading only. It starts no process and no service, and writes no file to a device. A unit check guards this. |
| Input checks | The server accepts six check types. A path must be a full local path with no wildcard and no `..`. A WMI class, property and namespace must be plain names. Text that goes into a query is escaped. The job is checked again in the process that asks the devices. |
| Which devices | Any valid computer name by default. Clear **Allow computers that are not in the results** to limit it to devices that the sources reported. |
| Network | The same as the live check: ICMP echo, TCP 135 and the dynamic RPC ports. A text log file check also uses SMB (TCP 445) to the administrator share. |
| Identity | The account that runs Bworld Secure. That account signs in to every computer name that an administrator enters. Enter only names of your own network. |
| Who can use it | Administrators of Bworld Secure, on the page on the server itself. Viewers, the API and MCP cannot start it or read its results. |
| Limits | 500 devices in one run and 30 at once by default. One run at a time. 12 checks in a set. 200 events, 200 log lines or 50 WMI rows for each check. A device that does not finish within 5 minutes is given up, and within 30 seconds in the WMI health test. When a device was given up, the process that asked the devices ends itself after the run, so no thread stays behind. |
| WMI health test | Four fixed reads: a connection to `root\cimv2`, `Win32_OperatingSystem`, one registry value through `StdRegProv`, and the service `Winmgmt`. It reads only, like every other check. |
| Result | `data\livechecks` holds the check sets, the last run of each set, and `hung.json`: the names of the devices that did not answer in time. The answers can hold log lines and registry values of devices. The folder lock covers it. |
| Record | Each run writes a `checks-*.log` in `data\logs`: who started it, the check set, each check and the counts. |

**The SCCM script.** When SCCM differs from a device, the Live check tab offers `Ask-SCCM-Client.vbs` as a download. Bworld Secure does not run it. An administrator runs it with a computer name. It calls `SMS_Client.TriggerSchedule` on that computer for four client actions: Discovery Data Collection, Hardware Inventory, Software Updates Scan and Software Updates Deployment Evaluation. It installs nothing, restarts nothing, and changes nothing on the SCCM server. It is the one script from Bworld Secure that does more than read, so review it before use.

**Detection tools.** One server that queries many devices over WMI in a short time matches the pattern of lateral movement. Tell the security operations team the server name and when checks will run, or ask for an exclusion for this server.

## Optional: this computer as a source

Off by default. When on, Bworld Secure reads the uninstall registry keys and the Windows version key of the computer it runs on, and the serial number and model by CIM. It can also run a Windows Update search (`IsInstalled=0`). The search downloads and installs nothing. No new network address is used by Bworld Secure itself; the Windows Update Agent contacts the update service that the computer already uses.

## Optional AI help

AI help writes a plan and a runbook for one Fix first action or one CVE, from what the last run found. It is off by default and runs only when an administrator selects **Write a plan** or **Write the runbook**.

| Topic | Detail |
|---|---|
| Where it connects | The address in **Settings > AI help**: a local model on your network, an OpenAI-type address, or `api.anthropic.com` for Claude. The **AI company** list fills in the address of well-known companies, such as OpenAI, Azure OpenAI, Google, DeepSeek, xAI and Mistral. The list is in the README. The list only fills in the field: the server contacts the one address that is saved. One HTTPS POST for each plan or runbook. **Show the models** in Settings sends one GET to the same address with the key, and nothing of a run. |
| What is sent | The findings of the run as counts: product name, installed and fixed version, update number, number of devices, number of servers, Windows version names, and the source that lists them (such as "SCCM 40"). Also the CVE ID, title, description, severity and CISA action, and "SCCM" or "Intune" as roll-out tools. |
| What is not sent | Device names, user names, serial numbers, sites, departments, the organization name, settings and secrets. The code that builds the request is `Get-VdAiFacts` in `lib\Ai.ps1`. |
| Local or cloud | With a local model the request stays on your network. With a cloud model, the counts and versions above leave it. |
| The key | Encrypted like the other secrets. It goes in a header to the AI address only. A redirect is not followed. A key over plain `http://` to another computer is refused. |
| What comes back | Text. It is cut to a fixed shape and size, saved in `data\ai-notes.json`, and shown as text. It is never run, and it never changes a count or a match. |
| Risk | The text can be wrong. Each plan and runbook says which model wrote it, and tells the reader to check it against the vendor advisory. |

## Optional branding

An administrator can set a logo, two colors, a font and a few words on writing style in **Settings > Management report**. The report, the plan and the runbook then use them. Three buttons can fill in the form. Each runs only when an administrator selects it, and saves nothing by itself.

| Topic | Detail |
|---|---|
| Logo | PNG or JPEG only. The browser redraws it on a canvas and stores the result as a PNG data address in `config.json`, at most 300,000 characters. The server accepts only that shape. An SVG or a web address is refused. |
| Colors from the logo | Done in the browser. Nothing is sent. |
| Colors from the website | One HTTPS GET of the address the administrator typed, and up to five style sheets from the same host. 20 seconds and 1 MB at most for each. Only `https://` is read. An IP address, `localhost`, a name with no dot and an address with a user name are refused. Only color codes are taken from the answer, and the answer is not stored. This is the one place where an administrator picks an outbound host that is not in the list above. |
| Limit of that check | A redirect is followed, and the name is not resolved first. A public name that points to an internal address is not stopped. Only an administrator on this computer can start the read, and only color codes come back. |
| Brand guide | The pasted text (at most 20,000 characters) goes to the AI model of **Settings > AI help** in one request. It needs AI help switched on. The text is not saved. A color that the model names but the text does not hold is marked for the administrator. |
| Writing style | The words in **How the organization writes** (at most 300 characters) are sent with each plan and runbook request. The organization name and the logo are never sent to the AI model. |
| In the documents | Colors are checked as `#rrggbb` and the font comes from a fixed list, so no free text reaches a style sheet. The downloaded documents hold no script. |
| The slides | The PowerPoint file is written by the page in the browser, with no library and no request. It holds text boxes, plain shapes and the logo. It holds no macro, no link and no outside reference. Text from the AI model is written as text, with XML characters escaped. |

## Optional API

The API and MCP address lets other tools and AI assistants read results. It is off by default. The full guide is in [API.md](API.md).

| Control | Detail |
|---|---|
| Separate process and port | `Api.ps1` runs as its own process. The page, its Settings and its actions stay on `localhost` and cannot be reached through the API port. |
| Read-only | The API accepts GET, and POST only for MCP messages. No path changes a setting, a file, a device or a deployment. It serves no file from disk except its own help page and logo. |
| Scope | With **Answer on the network** off, it listens on `127.0.0.1` only. With it on, it listens on HTTPS only. |
| Sign-in | A key for each caller, 256 random bits. Only the SHA-256 hash is stored. Optional: Windows sign-in (Negotiate) for members of one named group. |
| Least access | Each key is limited to the areas the administrator ticks. Device names are masked and user names left out unless the administrator switches that key to real names. Each switch is written to the log. |
| Bridge file | `mcp-bridge.ps1` is an optional script for the computer of an AI tool. It forwards MCP messages to the address with the key. It writes no file and refuses plain HTTP to another computer. |
| Abuse limits | A rate limit for each caller. An address that sends 20 wrong keys waits 10 minutes. Requests over 1 MB are refused. Optional list of allowed IPv4 ranges. |
| Browsers | No CORS headers are sent, so a page from another site cannot read an answer. MCP requests with a foreign `Origin` are refused. |
| Audit | Every request is logged with the time, result, key name, address and what was asked. Keys are never logged. |
| Setup | The network setup runs once, after a Windows prompt for administrator rights: a URL reservation, a certificate binding and one firewall rule. With no certificate given, it makes a self-signed one for 2 years. |

**AI assistants.** What an assistant reads is sent to its provider, unless the assistant runs on our own computers. Masked names keep device and user names out of that. Text in answers, such as device or project names, comes from scanned computers and could be written to look like an instruction. Each answer marks it as data, and no tool can change anything.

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

A run compiles two small C# helpers with `Add-Type`. The source of both is in the scripts and can be read there. The optional API compiles a third one, only when a Windows group is set.

- `lib\Common.ps1`: about 80 lines that turn data into JSON text. It opens no files and no network connections.
- `lib\Intune.ps1`: about 90 lines that read the Intune app inventory file, which Bworld Secure downloaded into `data\cache`. It reads that one file and opens no network connections.
- `Api.ps1`: about 15 lines that decide which API requests must use Windows sign-in. It opens no files and no network connections.

Where `Add-Type` is blocked, for example in Constrained Language Mode, Bworld Secure uses its PowerShell code for the first two. The run is slower and the result is the same. The API then works with keys only.

## Data at rest

- Results (device names, users, installed software, findings) are kept in the `data` folder on the SCCM server. With the CM_SysSupport views or Intune user details turned on, they also hold each owner's name, department, office, job title and manager.
- On start, Bworld Secure locks its whole folder to SYSTEM, Administrators and the run account. This keeps other users from reading results or editing the scripts that the daily run executes.
- Logs keep 30 runs and contain no secrets.
- Accepted risks (`data\accepted.json`) record who accepted each one, the reason and the end date. Only administrators of this page can add them, change the end date or remove them. Each change is written to the log and kept in `data\accepted-log.json` with the day and the person.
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
| The run account needs administrator rights on the devices that the live check asks. | Medium, when used | Use a dedicated account for Bworld Secure. Limit its rights to the device groups you check. The same rights are needed by any remote inventory tool. |
| The API, when it answers on the network, lets every holder of a key read results from another computer. | Medium, when turned on | Leave it off, or keep **Answer on the network** off. Otherwise: one key for each tool, masked names, an allowed address list, and a certificate from our own certificate authority. Review `data\api-requests.log`. |
| An AI assistant sends what it reads to its provider. | Medium, when used | Use masked keys for assistants. Limit the key to the areas needed. Follow our rules for that provider. |
| A local administrator on the server can read everything. | Accepted | The same administrators already control SCCM. |
| A viewer sees device names and user names in the lists. | Low | Put only people in the viewers group who may see them. A viewer gets no server names, no tenant IDs, no keys and no AI help. |
| **Ask Windows who opens the page** can be switched off. Then every account on the server is an administrator of the page. | Low | Leave it on. Only an administrator of the page can change it. |
| Sign-in over loopback uses NTLM, not Kerberos. | Low | The request never leaves the server. The page is not reachable from the network. |
| Not yet tested against our live SCCM, Intune and Defender. | n/a | Run the first-run checklist under change control before relying on the numbers. |

## Checks done

- 289 unit checks pass (matching logic, JSON, secret encryption, the cleaned run log, the read-only copy, update settings, API keys, masked names and MCP messages).
- Web server checks:
  - Requests marked as from other sites are refused with 403.
  - A foreign host name (DNS rebinding) is refused with 403.
  - GET and OPTIONS requests to action endpoints are refused with 405.
  - `api/certs` lists the certificates in the two Personal stores that have a private key: name, thumbprint, store and expiry date. It answers on localhost only, and it opens no private key.
  - A POST without the app header is refused with 400.
  - `../` paths and `config.json` are not served.
  - Security headers are present on every response.
  - These checks are in `tests\Browser-Tests.py` and run on GitHub for every change.
- Browser check: every page and export works with the protections on, with no console errors.
- Update checks (25):
  - An update with a script error is refused, with no change.
  - Updates from a folder and from a zip keep `config.json` and restart on the new version.
  - An update zip is checked before it is unpacked: at most 300 MB unpacked, at most 5,000 files, and no file path that leads outside its folder.
  - Every download stops at a size limit: 4 GB to a file, 400 MB as text, 300 MB for a CVE.org daily file. A CVE.org record over 8 MB is skipped.
  - The GitHub build steps that make a release are pinned to exact commits, and the repository check fails when one is not.
  - **Go back** restores the previous version.
  - GET and header-less POST to the update endpoints are refused.
