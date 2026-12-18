# Change Request: Bworld Secure vulnerability dashboard

| Field | Value |
|---|---|
| Change title | Add Bworld Secure, a read-only vulnerability dashboard, on the SCCM server |
| Requested by | <your name> |
| Date raised | <date> |
| Target server | <SCCM server> |
| Change type | Standard / Normal (choose per local policy) |
| Risk rating | Low |
| Planned window | <date>, <start time> to <end time> (outside business hours) |

## 1. Summary

Bworld Secure is a small PowerShell tool. It downloads the latest public vulnerability data and compares it with the devices we already manage in SCCM, Intune and Microsoft Defender. It then shows the results on a local web page.

The tool is read-only. It makes no changes to devices, SCCM, Intune or Defender.

## 2. Business reason

- **Patch priority.** We need to know which vulnerabilities are on our devices, how many devices each one affects, and which to fix first. Bworld Secure ranks them by severity, exploit likelihood (EPSS) and whether CISA lists them as known exploited.
- **Known exploited vulnerabilities.** CISA publishes a list of vulnerabilities that attackers are using now, with due dates. Bworld Secure shows which of these are on our devices.
- **Cross-check.** Bworld Secure compares its own findings with Defender's findings. This shows gaps in coverage, such as devices that one system knows about and another does not.
- **One view.** Today this needs three consoles and manual work. Bworld Secure puts it on one page, with filters and CSV export.

## 3. Scope

### In scope

- Copy a portable folder to the SCCM server (for example `D:\Tools\BworldSecure`).
- Start the tool by hand with `Start Bworld Secure.cmd`.
- Optional: one Windows scheduled task, `Bworld Secure - Collect`, that runs the data collection once a day (or every few hours, if you choose that).
- Optional: one Windows scheduled task, `Bworld Secure - Page`, that keeps the local page running without a window.
- Read access to the SCCM site database, Intune and Defender, as listed in the Permission Request.
- Outbound HTTPS from the SCCM server to the public data sources and Microsoft cloud APIs.

### Out of scope

- No software install. No Windows service. No PowerShell modules.
- Nothing listens on the network. The page answers only on `localhost` (port 5525) on the SCCM server.
- No firewall change on the SCCM server.
- No change to any device, SCCM setting, Intune policy or Defender setting.
- No email alerts or ticket creation. These may come in a later change.
- No IIS hosting. This may come in a later change.

## 4. Systems touched

| System | How Bworld Secure uses it | Access |
|---|---|---|
| <SCCM server> | Runs the tool from a folder | Local admin (existing) |
| <SQL server>, database <CM_XXX> | SELECT queries on SCCM views, including update deployment status | db_datareader |
| <SQL server>, CM_SysSupport database (optional) | SELECT queries on two views: device owner and user details | db_datareader |
| Mail server (optional) | Sends the email summary after each run, if turned on | SMTP relay or a mail account |
| Microsoft Intune (Graph API) | Reads managed devices and installed apps | Read-only app permissions |
| Microsoft Defender for Endpoint API | Reads devices, vulnerabilities and software | Read-only app permissions |
| Microsoft Entra ID | Hosts the app registration used to sign in | New app registration |
| Public feeds (CISA, Microsoft MSRC, NIST NVD, CVE.org, FIRST EPSS) | Downloads vulnerability data | Public, anonymous HTTPS |

## 5. How it works

1. The admin double-clicks `Start Bworld Secure.cmd`. A PowerShell window opens and the browser opens `http://localhost:5525/`.
2. "Run now" in the page, or the optional daily task, starts a collection run. The run:
   - downloads the public vulnerability feeds (about 60 MB in total)
   - reads SCCM with a few SELECT queries (about 5,000 devices)
   - starts one Intune report export and one Defender export, and downloads the results
   - matches the data and writes the results to the tool's `data` folder
3. A typical run takes a few minutes.
4. Closing the PowerShell window stops the page.

## 6. Risk assessment

| Risk | Likelihood | Impact | Control |
|---|---|---|---|
| Load on the SCCM SQL server | Low | Low | A few read queries per run. Schedule the run outside business hours. |
| Changes to devices or management systems | None | None | All access is read-only. SQL account has db_datareader only. API permissions are read-only. |
| Exposure of the page to the network | Low | Medium | The page listens on localhost only and refuses requests from other computers. No firewall port is opened. |
| Other websites reading or triggering the page | Low | Medium | Requests from other sites and foreign host names are refused. Actions need POST with the app's own header. See `Security-Review.md`. |
| Exposure of stored secrets | Low | Medium | Secrets are encrypted with Windows DPAPI in user scope, so only the run account can read them. `config.json` is limited to Administrators, SYSTEM and the run account. Certificate sign-in is preferred over a client secret. |
| Sensitive data at rest | Low | Medium | Device names, user names, owner names, job titles, managers, installed software and findings stay in the tool's `data` folder on the SCCM server. On start, Bworld Secure locks its folder to SYSTEM, Administrators and the run account. |
| App credential expiry | Medium | Low | Record the certificate or secret expiry date. Renew before expiry. The tool reports a sign-in error if it expires. |
| Third-party feed outage | Low | Low | The tool keeps the last good copy of each feed and uses it if a download fails. |
| Email summary sent to the wrong people | Low | Low | Off by default. The email holds CVE IDs, titles and counts only, no device or user names. Recipients are set in Settings and tested with **Send a test email**. |
| An accepted risk hides a real exposure | Low | Medium | Each one needs a reason and an end date within one year. The report lists every accepted risk and who accepted it. |
| A tool update breaks the page | Low | Low | Updates run only from the Settings button. Scripts are checked before any change, the old files are backed up, and **Go back** restores them in one step. |

Overall risk: **Low**.

## 7. Implementation steps

1. Confirm the permissions in the Permission Request are in place (SQL, Entra app, outbound HTTPS).
2. Copy the Bworld Secure folder to `<SCCM server>` (for example `D:\Tools\BworldSecure`).
3. Unblock the files: `Get-ChildItem -Path D:\Tools\BworldSecure -Recurse | Unblock-File`.
4. Double-click `Start Bworld Secure.cmd`.
5. In the page, open **Settings** and enter the SCCM, Azure app, Intune and Defender details.
6. Run the tests in section 8.
7. Optional: turn on the scheduled run in **Settings > Data collection > Scheduled run**.

## 8. Test plan

| Step | Action | Expected result |
|---|---|---|
| 1 | Settings > General > **Test internet feeds** | Each feed shows OK |
| 2 | Settings > SCCM > **Test SCCM connection** | "Connected" with a count of active SCCM clients |
| 3 | Settings > Intune > **Test Intune connection** | Sign-in works and a managed device read succeeds |
| 4 | Settings > Defender > **Test Defender connection** | Sign-in works and a machine read succeeds |
| 5 | Click **Run now** | The run finishes with status "Done" and no errors |
| 6 | Pick 3 devices in Bworld Secure | OS build, last seen and installed apps match the SCCM console or Intune |
| 7 | Pick 3 CVEs in Bworld Secure | Affected devices broadly match the Defender portal for the same CVE |

## 9. Rollback plan

Rollback takes about 10 minutes and needs no outage.

1. Close the Bworld Secure PowerShell window.
2. If a scheduled task was turned on, remove it in Settings, or delete the tasks `Bworld Secure - Collect` and `Bworld Secure - Page` in Task Scheduler.
3. Delete the Bworld Secure folder.
4. Delete the Entra app registration, or remove its certificate or secret.
5. Remove the SQL user from db_datareader in <CM_XXX>, and drop the user and login if they were created for Bworld Secure.

No other system was changed, so nothing else needs to be undone.

## 10. Communication

Send the notice in `Notice.md` to IT colleagues before the change window.

## 11. Contacts

| Role | Name | Contact |
|---|---|---|
| Change owner (SCCM and Intune admin) | <your name> | <email / phone> |
| SQL DBA | <name> | <email / phone> |
| Entra / Azure admin | <name> | <email / phone> |
| Security team | <name> | <email / phone> |
| Network team | <name> | <email / phone> |

## 12. Approvals

| Role | Name | Decision | Date |
|---|---|---|---|
| Change owner | <your name> | | |
| Change manager / CAB | <name> | | |
| Security | <name> | | |
| SQL DBA | <name> | | |
| Entra / Azure admin | <name> | | |
