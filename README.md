<img src="web/logo.png" alt="Bworld Secure logo" width="140" align="right">

# Bworld Secure

Bworld Secure compares the latest public vulnerability data with the devices in SCCM, Intune and Microsoft Defender. It shows which vulnerabilities are on your devices, how many devices each one affects, and what to fix first.

- Read-only: it never changes SCCM, Intune, Defender or any device.
- Portable: one folder, Windows PowerShell 5.1, no installs and no modules.
- Local: the page answers only on `http://localhost:5525/` on the server it runs on.
- Private: results stay in its own folder. There is no telemetry.
- Signed in: Windows says who opens the page. Administrators change things. Viewers read.

![The Vulnerabilities page with demo data](docs/img/vulnerabilities.png)

The screenshots in this repository show demo data. The devices are made up.

## What you need

| Need | Detail |
|---|---|
| Windows | Windows Server 2016 or newer, or Windows 10 or 11, with Windows PowerShell 5.1 |
| A browser | Edge, Chrome or Firefox on the same computer |
| Internet | Outbound HTTPS to the public feeds, directly or through a proxy |
| At least one source | SCCM (SQL read access), Intune or Defender (an Entra app registration). None is needed for demo data. |

Nothing is installed. To remove Bworld Secure, turn off the scheduled run and **Run without a window** in Settings, then delete the folder.

## Start

1. Download the repository as a zip (**Code > Download ZIP**) and extract it on the server, for example to `D:\Tools\BworldSecure`.
2. Unblock the files: `Get-ChildItem D:\Tools\BworldSecure -Recurse | Unblock-File`
3. Double-click `Start Bworld Secure.cmd`. Your browser opens the page.
4. Open **Settings**, fill in each source, and use its Test button. For Intune and Defender, the **Help** tab gives you the request for your security team and shows where each value comes from.
5. Select **Save settings**, then **Run now**.
6. To let colleagues in, fill in a Windows group in **Settings > This page**. See [Who can open the page](#who-can-open-the-page).

To try it without SCCM, Intune or Defender, select **Run with demo data**. The feeds are real. The 5,000 devices are made up.

The full first-run steps are in [docs/First-Run-Checklist.md](docs/First-Run-Checklist.md).

## Use it

One pass, from the scan to the fix.

| Step | Where | What you do |
|---|---|---|
| 1. Scan | **Settings > Data collection** | Select **Run now**, or turn on the [scheduled run](#scheduled-run). Each run reads the feeds and your devices again. |
| 2. Look | **Vulnerabilities** | Filter by product, severity or known exploited. Select a device count for the [CVE page](#pages) and its devices. |
| 3. Pick | **Fix first** | Work from the top. Open an action for its fix steps and devices. See [Fix first](#fix-first). |
| 4. Get approval | **Fix first**, or a CVE page | Select **Write a plan**. Copy it into the change request, or select **Download the slides**. See [AI help](#ai-help-plan-and-runbook). |
| 5. Do the work | The same place | Select **Write the runbook** and hand it to the technicians. Each step states the result they should see. |
| 6. Check | **Live check** | Select **Check live** on a device list. It tells you which devices are fixed. See [Live check](#live-check). |
| 7. Report | **Report** | Print it, or download it, for management. See [Management report](#management-report). |

Steps 4 and 5 need **Settings > AI help**. Step 6 needs **Settings > Live check**. Both are off until you turn them on.

More things you will want:

| I want to | Go to |
|---|---|
| Let colleagues see the results | [Who can open the page](#who-can-open-the-page), or the [read-only copy](#read-only-copy-for-other-people) |
| Hide a CVE I cannot fix yet | [Due dates and accepted risks](#due-dates-and-accepted-risks) |
| Prove why a device is on a list | [Why a device is listed](#why-a-device-is-listed) |
| Give an auditor the evidence | [Evidence](#evidence) |
| See if a fix is reaching the devices | [Follow a fix](#follow-a-fix) |
| Know what is due next | [Due soon](#due-soon) |
| See what the new Microsoft release means for my devices | [New from Microsoft](#new-from-microsoft) |
| Find a failed update that a newer one replaced | [Deployment status](#deployment-status) |
| Find out why a device does not take an update | [What stops an update](#what-stops-an-update) |
| See which Windows version or software loses support soon | [End of support](#end-of-support) |
| See which department or ring falls behind on updates | [Months behind](#months-behind) |
| Ask a list of devices my own question | [Custom checks](#custom-checks) |
| Find the devices where WMI is broken | [Find the devices where WMI is broken](#find-the-devices-where-wmi-is-broken) |
| Find classic Teams that new Teams left behind | [Check sets](#check-sets) |
| Find vulnerable libraries in code projects | [Code scan](#code-scan) |
| Send the alerts to a SIEM | [Send alerts to a SIEM](#send-alerts-to-a-siem) |
| Choose the AI company and the model | [AI companies](#ai-companies) |
| Know what goes to the AI model | [What goes to the AI model](#what-goes-to-the-ai-model) |
| Check only the computer that runs Bworld Secure | [This computer](#this-computer) |
| Know what changed since yesterday | [What changed](#what-changed) and [Alerts](#alerts) |
| Get a mail each morning | [Email summary](#email-summary) |
| See devices by department or site | [Groups](#groups) |
| Put my logo on the report | [Your logo and colors](#your-logo-and-colors) |
| Check one computer by hand | [Check a computer](#check-a-computer) |
| Let another tool read the data | [API and MCP](#api-and-mcp) |
| Keep it running after a restart | [Run without a window](#run-without-a-window) |
| Get a newer version | [Update](#update) |
| Fix a problem | [docs/Troubleshooting.md](docs/Troubleshooting.md) |

## Documents

| Document | For | What |
|---|---|---|
| [First-run checklist](docs/First-Run-Checklist.md) | The admin who installs it | Every step of the first run, with what a pass looks like |
| [How it works](docs/How-It-Works.md) | Admins and developers | The steps of a run, what is stored, what leaves the server, the code layout |
| [Troubleshooting](docs/Troubleshooting.md) | Anyone with a problem | What you see and what to do |
| [API and MCP](docs/API.md) | Admins, and anyone who connects a tool or an AI assistant | Setup, keys, every question you can ask, and how it is kept safe |
| [Permission request](docs/Permission-Request.md) | DBA, Entra admin, firewall team | The exact read-only access to grant, with rollback |
| [Security review](docs/Security-Review.md) | Security team | Access, network, secrets, data at rest and remaining risks |
| [Change request](docs/Change-Request.md) | Change board | A change request you can fill in |
| [Notice](docs/Notice.md) | IT and security teams | A short notice to send before go-live |
| [Changelog](CHANGELOG.md) | Everyone | What changed in each version |

The request, review and notice documents are templates. Replace the parts in `<angle brackets>` with your own names.

## What it reads

| Source | What | How |
|---|---|---|
| CISA KEV | Known exploited vulnerabilities and due dates | Public JSON |
| Microsoft MSRC | Monthly security updates: CVE, KB, fixed build per Windows version | Public CVRF API |
| NIST NVD | Known exploited CVEs and recent critical and high CVEs, with affected product versions | Public API, optional free key |
| CVE.org | Product and versions of new CVEs that NVD has not analysed yet | Public daily file on GitHub |
| FIRST EPSS | Exploit likelihood per CVE | Public daily file |
| endoflife.date (optional) | The date on which a Windows version or a software version loses security updates | Public JSON, a fixed list of 19 products, once a week |
| SCCM | Devices, OS build, model, serial, primary user, OU, site, collections, installed software, missing updates | SQL SELECT on site database views |
| CM_SysSupport views (optional) | Owner, department, office, job title and manager of each SCCM device, and the Lenovo model name | SQL SELECT on two views in the TOOLS database |
| Intune | Managed devices, installed apps, user department and office, and optionally update rings | Microsoft Graph, app-only sign-in |
| Defender | Onboarded machines and their vulnerability findings | Defender for Endpoint API, app-only sign-in |
| This computer (optional) | The Windows build, the installed programs and the missing updates of the computer that runs Bworld Secure | Registry read and a Windows Update search |

The permissions each team grants are in [docs/Permission-Request.md](docs/Permission-Request.md).

## How matching works

- **Windows:** the device build (for example `10.0.26100.7019`) is compared with the fixed build Microsoft lists for each CVE. A build Microsoft no longer lists is shown as an unsupported version.
- **OS patch status:** up to date, 1 month behind, 2+ months behind, unsupported version, or not reported. The exact number of months is on the Groups tab. See [Months behind](#months-behind).
- **Apps:** installed app names are matched to NVD product names strictly. A version inside the vulnerable range is a match. A product with no version to compare is a possible match. Possible matches are listed on the **Possible** tab for a check by hand. They are not counted as vulnerable, unless **Include possible matches** is ticked.
- **New CVEs:** NVD names the affected product days or weeks after a CVE is published. Until then the CVE is matched from its CVE.org record, which names the product and versions on the first day. Only a product with a version to compare is used. The CVE page then shows **Matched with: CVE.org product data**. Switch it off in **Settings > General**.
- **SCCM missing updates:** updates SCCM reports as required are matched to Microsoft CVEs. This finds Office, .NET, SQL and Exchange fixes.
- **Defender:** Defender findings are added as their own source. Each CVE shows who found it: Bworld Secure, Defender, or both.
- **One device, many sources:** the same machine in SCCM, Intune and Defender is joined by Entra device ID, then serial number, then name.
- **App name fixes:** when an app is not matched because its installed name differs from the NVD product name, add a line in **Settings > General > App name fixes**: `Acme PDF Studio => acme:pdf_studio`. The left part is any part of the installed name. The right part is the NVD vendor and product. The **Apps with no match** list on the Products tab shows which names to look at.

## Pages

The menu sorts the pages into five groups.

| Group | Use it to | Pages |
|---|---|---|
| Find | See what is wrong | Vulnerabilities, Possible, Alerts, Code |
| Fix | Decide what to do first, and report it | Fix first, Report |
| Inventory | Look up devices and products | Devices, Products, Groups, Coverage |
| Ask devices | Get an answer from the devices now | Live check, Custom checks |
| Setup | Set up the tool and get help | Settings, API, Help |

A viewer does not see Ask devices, Settings or API.

| Page | What it shows |
|---|---|
| Vulnerabilities | Headline counts, Windows patch status, what changed, workstations against servers, and every CVE on your devices. Filter by product, severity, known exploited and who found it. Click a device count for the CVE page. |
| CVE page | Details, how to fix it, an optional AI plan and runbook, and the affected devices broken down by source, OS and build, patch status, model, last seen, primary user, site, department, SCCM collection and who found it. Click a bar to filter. |
| Devices | Every device with its CVE counts. Click a device for its fixes and CVEs. |
| Products | Every product with vulnerabilities and the devices affected. Below it: the most installed apps that match nothing. |
| Possible | CVEs that name software on your devices, where no version could be compared. A list to check by hand. It is not counted as vulnerable. |
| Fix first | The work list: actions ranked by the devices with a known exploited CVE they fix, with fix steps and device lists. Below it, the devices that cannot get a fix now. |
| Alerts | What changed between runs, by severity. Mark alerts as handled, watch key servers, and send alerts to a SIEM. |
| Code | Code projects on company computers: vulnerable libraries, malicious packages, and passwords left in the code. |
| API | Lets your other tools and your AI assistant read the data: status, keys, examples to copy, and recent requests. |
| Help | How to use the page, step by step. Who can open it and what each role sees. Then how to set up Intune and Defender: choose what to read, copy the request for the security team, the certificate steps, where each Settings value comes from, and what to do when a test fails. |
| Groups | Devices by workstations and servers, department, manager, office, site, OU or operating system. Click a row for its devices, or copy its computer names. |
| Live check | Asks devices directly: fixed, still vulnerable, or restart needed. Compares the answers with the inventory: same, inventory is old, missed, or no answer. |
| Custom checks | Your own questions to a list of devices: a registry value, a file, a service, WMI, the event log or a log file. With Pass and Fail. Also a WMI health test, which finds the devices where WMI is broken or hangs. |
| Coverage | Devices missing from Defender, devices only in Defender, unsupported Windows versions and devices not seen lately. |
| Report | A management report: where we are, targets, and a ranked top-10 action plan. |
| Settings | Every setting, Test buttons, Run now and the scheduled run. Select a card title to open or close the card. |

| CVE page | Devices | Groups | Report |
|---|---|---|---|
| ![A CVE page with its fixes](docs/img/cve.png) | ![The device list](docs/img/devices.png) | ![Devices grouped by department](docs/img/groups.png) | ![The management report](docs/img/report.png) |

| Possible | Products | Coverage | Help | Settings |
|---|---|---|---|---|
| ![The Possible page: five CVEs that name software with no version in the inventory, with the devices to check](docs/img/possible.png) | ![The Products page: every product with a vulnerability, with the devices affected and who found it](docs/img/products.png) | ![The Coverage page: where the devices come from, and the devices a tool missed](docs/img/coverage.png) | ![The Help page: the seven steps and the table of the menu groups](docs/img/help.png) | ![The Settings page: Data collection is open, the other cards are closed](docs/img/settings.png) |

All pictures show demo data. The devices are made up.

Every device list also has a **Copy computer names** button. It copies the names in the list, filtered as shown, one per line, ready to paste into an SCCM collection import. Filter by **Source** first to copy only SCCM devices.

Every fix has a **Get the fix** link. It opens download links and install steps:

- **Windows and Microsoft updates:** the exact KB, its Microsoft Update Catalog link, the KB article, and the update file links from your own SCCM catalog when SCCM is a source. Steps cover a test install with DISM or wusa.
- **Common third-party apps** (Chrome, Firefox, Edge, 7-Zip, Notepad++, WinRAR, VLC, Adobe Reader, Zoom, PuTTY, WinSCP, Git, Wireshark, KeePass, FileZilla, Node.js, Python, Java, Microsoft 365 Apps): the official download page, the version needed and a silent-install command.
- **Other apps:** the version needed and the NVD page, which lists the vendor's advisory.
- **Retired products:** classic Microsoft Teams, Adobe Flash Player, Adobe Shockwave Player, Microsoft Silverlight, QuickTime for Windows and Skype have no newer version. The action is named **Remove**, not **Update**, and the steps say how to remove the product. For classic Teams the steps cover Teams Machine-Wide Installer and the copy that stays in each user profile, with the commands to copy. Bworld Secure removes nothing by itself.

Under the steps, **Install it on many devices** lists each way to roll the fix out: SCCM, Intune, WSUS, Windows Update, or any other tool. Use the one that patches those devices.

Bworld Secure installs nothing. It only shows links and steps.

## Owner details

If your SQL server has the CM_SysSupport database (often called TOOLS), Bworld Secure can read the owner of each SCCM device from it.

1. Open **Settings > SCCM**.
2. Fill in **CM_SysSupport database**, for example `TOOLS`.
3. Select **Test SCCM connection**. It says how many computers have owner data.
4. Select **Run now**.

What you get:

| Field | From |
|---|---|
| Owner | `v_SCCM_ComputerUserOwner`: the SCCM primary user, or the most frequent console user. **Use primary user** picks which comes first. |
| Model | `v_SCCM_ComputerUserOwner`: Lenovo devices show the model name, not the machine type code. |
| Department, Office, Job title, Manager | `v_SCCM_Users`, matched on the owner's user name. |

- The department replaces the OU in the Department column and the report. The OU stays in its own column.
- If `v_SCCM_Users` fails, Bworld Secure reads the same fields from `v_R_User` in the site database. This view fails as a whole when one user's manager is not in an OU.
- The run account needs read access to the TOOLS database. db_datareader is enough.

## What changed

The first page has a **What changed** box. Pick **Since yesterday**, **Last 7 days** or **Last 30 days**.

| Tile | Meaning |
|---|---|
| New vulnerabilities | CVEs first found on a device in that time. Click to list them. |
| Fixed on every device | CVEs that were on a device and are now on none. |
| Newly past due | CVEs whose due date passed in that time. Click to list them. |

Counting starts with the second run. The first run has nothing to compare with.

## Groups

The **Groups** tab answers "who has the most to fix". Pick what to group by: workstations and servers, department, manager, office, site, OU or operating system.

- Each row shows the devices, how many have a known exploited CVE, and the Windows patch level of the group.
- Click a row to list its devices on the Devices tab.
- **Copy names** copies the computer names of one group, one per line.
- Department, manager and office need owner details. See the next section.

### Months behind

The card **Months behind** at the top of the Groups tab counts your Windows devices by the monthly updates they miss.

- Select a line, for example **2 months behind**, to list its devices.
- The table below has **2 or more months behind**, **Average months behind** and **Windows out of support** for each group. Sort on a column to see which department, site or update ring falls behind.
- Device tables have a column **Months behind**. Turn it on with **Columns**. The device export has it too.
- Bworld Secure compares the Windows build of a device with the build that each monthly release needs.
- On the first run the count goes back as far as **Microsoft months to read** in Settings, 3 by default. Bworld Secure keeps each month in `data\os-months.json`. So the count grows by one month with every month it runs, up to three years.
- A device behind every month that Bworld Secure knows shows as "3 or more". The card says how far back the count goes.
- A Windows version that gets no updates any more has no count. It is on the line **Windows version out of support**.

## Fix first

![The Fix first page: one fix that is followed, then the actions ranked by the devices with a known exploited CVE. Demo data.](docs/img/fix-first.png)

The **Fix first** tab is the work list. It ranks actions the same way as the report: first by the devices with a known exploited vulnerability they fix, then by critical vulnerabilities. **Order** changes the ranking to the most vulnerabilities closed, or to the most devices.

- Select an action to open it. It shows the fix steps, every way to install it, and the vulnerabilities it fixes.
- **Show devices** lists the devices of that action on the Devices tab. **Copy names** copies their computer names.
- **Left after this step** counts the devices that still have a known exploited vulnerability after every step down to that row.

Below the list, **Devices that cannot get a fix now** counts the devices that a deployment does not reach:

| Row | Meaning |
|---|---|
| Windows version out of support | No security update exists. Upgrade Windows. |
| Update install failed | SCCM reports a failed install. |
| An old update still shows as required | A newer update that replaces it is installed. The device has the fix. See [Deployment status](#deployment-status). |
| Waiting for a restart | An update is installed but not active, or Windows itself reports a waiting restart. |
| Low disk space (under 10 GB free) | C: is nearly full. A monthly update can fail. |
| The update scan fails | The device cannot ask for updates, so it gets none. |
| No update scan for 14 days or more | The device has not asked for updates. |
| No contact for 14 days or more | The device is off, or off the network. |
| Only in Intune, in no update ring | Needs **Read update rings**. |
| Update ring error or conflict | Needs **Read update rings**. |

The tab uses data from the last run. It needs no new permission.

### Follow a fix

A deployment takes days. Follow a fix to see if it reaches the devices.

1. Open a fix on Fix first.
2. Select **Follow this fix**.
3. Look at the card **Fixes you follow** after the next runs.

| Column | What it tells you |
|---|---|
| Devices at the start | The count of the last run before you followed the fix |
| Devices now | The count of the last run. **Done** when no device needs the fix. |
| Progress | The share of the devices that is fixed, and in how many days |
| Each run | A line with one point per run |

- **Show devices** lists the devices that still need the fix.
- The counts are for every device in view of the run, without accepted risks. The device filters at the top do not change them.
- A fix that comes back, for example on a device that was restored, is open again.
- **Stop following** removes the fix and its counts. Viewers see the card. Only an administrator follows a fix or stops.

### Due soon

The card **Due soon** lists the fixes whose vulnerabilities reach their due date in the next 7, 14 or 30 days. The soonest is at the top. It shows the first due date, the days left, the vulnerabilities due and the devices.

- A fix that is already past due is not here. Use the filter **Past due only** on the Vulnerabilities tab for those.
- **List the vulnerabilities** opens the Vulnerabilities tab with only these.
- The due dates come from your fix-time targets, or from the CISA due date if that is sooner. See [Due dates and accepted risks](#due-dates-and-accepted-risks).

### New from Microsoft

The card **New from Microsoft** shows what one monthly Microsoft release means for your devices. Use it on release day, before you deploy.

- The line at the top counts the vulnerabilities of that release that are on your devices, how many are known exploited or critical, and the devices that need an update.
- The table has one row per fix, with its devices and the KB.
- **Release** picks an earlier month. **Export CSV** gives the table for a change request.
- The card counts only what is on your devices. It follows the device filters at the top.

### End of support

![The End of support card: eleven product versions with the date, the time left and the number of devices. Seven have ended. Demo data.](docs/img/end-of-support.png)

The card **End of support** lists the Windows versions and the software on your devices that lose security updates. After that date the vendor writes no fix, so new vulnerabilities stay open.

- Versions that have lost support are at the top, marked **Ended**. Then come the versions that lose it next, soonest first.
- Each row has the date, the time left and the devices. **Show devices** lists them. **Export CSV** gives the table for a budget or an upgrade plan.
- **Show** picks how far ahead to look: 6, 12 or 24 months, or every date.
- **Vendor page** opens the lifecycle page of the vendor.
- A device panel shows the end of support of its Windows version and its software.

What it checks:

| Kind | Products |
|---|---|
| Operating system | Windows and Windows Server |
| Microsoft software | SQL Server, Office, Visio, Project, .NET, .NET Framework, Exchange, SharePoint, Visual Studio, PowerShell |
| Other software | Oracle Java, Python, Node.js, PHP, Apache Tomcat, PostgreSQL, MySQL, MongoDB, Citrix Virtual Delivery Agent |

Things to know:

- Microsoft gives Windows Enterprise and Education a later date than Home and Pro, and LTSC a later one again. Bworld Secure reads the edition from the name that SCCM gives. Intune does not give the edition. For a device that is only in Intune, the row shows the Home and Pro date and names the later date.
- For SQL Server the date is that of the latest service pack. An older service pack ended sooner.
- Where the vendor sells extended updates after the date, the row says until when.
- Software that updates itself and has no versions with an end date, such as a browser or Microsoft 365 Apps, is not in this list.
- macOS, iOS and Android are not checked. Their vendors publish no end dates.
- The dates come from [endoflife.date](https://endoflife.date), a public list kept by volunteers. Check the vendor page before you commit a budget to a date.
- Bworld Secure downloads the same 19 products on every server, once a week. It sends nothing about your devices or your software.
- If the server cannot reach endoflife.date, Bworld Secure uses its saved copy. With no saved copy, it uses the list that came with the version you installed. Switch the download off in **Settings > General > Read end of support dates**.

## Patched or not

Bworld Secure decides "patched or not" from what each device reports: its Windows build and its installed app versions. The tool that installs your updates plays no part. SCCM, Intune, WSUS, Windows Update and a script all give the same answer.

A Windows fix box starts with a **Not patched yet** line. It counts the devices that still need the update, and how many are only in SCCM, only in Intune, or in both.

## Deployment status

For Windows and Microsoft updates, each fix box also shows the SCCM deployment status of that KB:

- Which deployments include it, and to which collections. "No deployment includes this update" is a fact about SCCM only. The devices may get the update another way.
- How many devices still need it: failed, waiting for a restart, installing or waiting, or no install state yet.
- **Copy failed** and **Copy restart needed** copy those computer names, one per line.

**A replaced update that still shows as failed.** Microsoft sometimes replaces an update with a newer one. You deploy the newer one. SCCM can then keep the old update as required, and its deployment as failed, on devices that already have the newer one. Those devices have the fix.

- The fix box says **Replaced**, names the update that replaces it, and counts the devices that have the newer update.
- **Copy newer update installed** copies their names.
- On Fix first, the line **An old update still shows as required** lists these devices. They are not counted under **Update install failed**.
- What to do: take the old update out of its deployment in SCCM. Bworld Secure does not change the deployment.
- Bworld Secure looks one step up: the updates that directly replace this one. The device still stays on the list of the old KB until SCCM stops reporting the old update as required.

In a device panel, the fix box also says when the install failed on that device or it waits for a restart. This is read from SCCM views. Bworld Secure does not create or change deployments.

## What stops an update

A device can be in a deployment and still not take the update. Bworld Secure reads what the SCCM client reports, and shows it in two places.

- **In a device panel**, the box **What can stop an update here** lists what was found on that device.
- **On Fix first**, "Devices that cannot get a fix now" counts the devices for each cause. The disk and scan lines count only devices that still need a fix.

| What it finds | Where it comes from |
|---|---|
| A restart is waiting, and what asked for it | SCCM, `v_CombinedDeviceResources` |
| Low disk space: under 10 GB free on C: | SCCM hardware inventory, `v_GS_LOGICAL_DISK`. For Intune devices, the free space Intune reports. |
| The update scan fails, with the error | SCCM, `v_UpdateScanStatus` |
| No update scan for 14 days or more | SCCM, `v_UpdateScanStatus` |
| The error of a failed install | SCCM, `v_UpdateComplianceStatus` |

- An error is shown with its code and what it means, for example `0x8024402C (cannot reach the update server (proxy or DNS))`. A code that Bworld Secure does not know is shown as the code alone.
- The fix box of a KB lists the three most common install errors of that update.
- Disk space is as old as the last hardware inventory of the device.
- A device that is only in Intune has the disk space, and no restart or scan data.
- **Settings > SCCM > Test SCCM connection** says if these views can be read. Without one of them, that part is left out. Nothing else changes.

## Intune update status

For a Windows update, the fix box also has an **In Intune** line. It covers every Windows device that needs the update and is in Intune.

A device that is in both SCCM and Intune shows in both lines. Bworld Secure does not ask which tool patches a device. Each line reports what that system knows.

- How many of them need the update, and when they last checked in. A device that has not checked in for 14 days cannot get the update.
- **Copy not checking in** copies those computer names.

Tick **Read update rings** in **Settings > Intune** to see more. It needs the Graph permission DeviceManagementConfiguration.Read.All.

- The update ring of each device, with the ring's wait after release, its deadline, and whether it is paused.
- **Devices in no update ring.** These get updates only by Windows defaults. **Copy no ring** copies their names.
- Devices where a ring reports an error or a conflict.

Bworld Secure reads the rings. It does not create or change them. The install state of each update on each Intune device is not available from Graph without Windows Update for Business reports, so it is not shown.

## Due dates and accepted risks

Each vulnerability gets an **Open since** date: the first run that found it on a device. Its **Due** date is open since plus your fix-time target for its severity. A CISA due date that is sooner wins. Set the targets in **Settings > Management report**. The defaults are Critical 15 days, High 30, Medium 60 and Low 90.

- The tile **Past your fix-time target** and the filter **Past due only** list what is late.
- **Fix first > Due soon** lists what is due in the next days. See [Due soon](#due-soon).
- The report shows the count past due and the average time to fix over the last 90 days.
- On the first run, open since is the CVE's publish date, because there is no earlier run to go by.

Some risks you cannot fix yet, for example a business exception. Open the CVE page or the device panel and select **Accept the risk**. Enter a reason and an end date, up to one year ahead. Until that date, the CVE or device is left out of counts, lists and the report. Tick **Include accepted risks** at the top of the page to see them. The report lists every accepted risk. Remove one in **Settings > Accepted risks**.

To keep an accepted risk longer, select **Change the end date** on the CVE page, the device panel or in **Settings > Accepted risks**. Pick the new date and select **Save the new date**. The reason and the first person stay. Bworld Secure keeps every change: added, end date changed and removed, with the day, the person and the old date.

![An accepted risk on a CVE page, with the form for a new end date open. Demo data.](docs/img/accepted-risk.png)

## Why a device is listed

A list is only useful if you can prove each line. Bworld Secure shows the record behind every match.

- **On a CVE page**, the device list has the column **Found as**. It shows the software and version found on each device. **Export CSV** adds **Reported by** and **Matched to**.
- **A device can show Up to date and still be on a CVE list.** **OS patch status** covers the operating system only. The device is listed for the software in **Found as**, such as an old .NET runtime or a browser. That software needs its own update. The CVE page says how many devices this applies to.
- **In the device panel**, each fix has **Why this device is listed**. Select it to see the record.

![The device panel with Why this device is listed open. Demo data.](docs/img/why-listed.png)

| Column | What it tells you |
|---|---|
| Found as | The name, as the inventory gives it |
| Version on the device | The version or build the inventory gives |
| Publisher | The publisher the inventory gives |
| Reported by | SCCM, Intune, Defender or this computer |
| Matched to | The NVD product the name was matched to, Microsoft's update data, or Defender's own finding |

If the name was matched to the wrong product, correct it in **Settings > General > App name fixes**.

## Evidence

Two documents answer "show me" for an auditor or a change board. Both carry your logo and colors. Administrators and viewers can download them.

| Document | Where | What is in it |
|---|---|---|
| Evidence for one month | **Report**, then pick the month and select **Download evidence (HTML)** | The runs of the month, what was first found, what was fixed and in how many days, what was late, and every change to the accepted risks |
| Evidence for one CVE | The CVE page, **Evidence (HTML)** | The CVE, when it was first found and when it is due, the fix, the accepted risk and its changes, and each device with the record that put it on the list |

Open the file in a browser and print it to make a PDF.

| Evidence for one CVE | Evidence for one month |
|---|---|
| ![An evidence document for one CVE, with a made-up company logo. Demo data.](docs/img/evidence-cve.png) | ![An evidence document for one month, with a made-up company logo. Demo data.](docs/img/evidence-month.png) |

- A vulnerability counts as fixed when a run finds it on no device.
- Days to fix are counted from the first run that found it. A CVE that was already there on your first run shows no days.
- CVEs fixed before version 1.31.0 show the ID and the dates, without the severity and title.

## Email summary

Bworld Secure can send an email after each run. Fill in **Settings > Email summary** and select **Send a test email**.

**Email me when a run fails** is on by default. You then also get a short email when a run fails, or when it finishes but SCCM, Intune or Defender was not read. It cannot tell you that the scheduled run never started, so check the "Data from" date on the page now and then.

The email lists new known exploited CVEs, new CVEs, fixed CVEs, items past due, items due in the next 7 days and the product versions that lose support in the next 90 days, with the change since the last run. Pick **Only when something is new or fixed** to skip quiet days. The first run sends nothing, because there is nothing to compare yet. A failed email is written to the run log and does not stop the run.

## Alerts

![The Alerts page: open alerts by severity, then each alert with its time, kind and a Mark as handled button. Demo data.](docs/img/alerts.png)

The **Alerts** tab lists what changed between runs. The number on the tab counts critical and high alerts that nobody has marked as handled.

| Alert | Severity |
|---|---|
| A new known exploited CVE is on your devices | Critical |
| A CVE on your devices is now known exploited | Critical |
| A watched device has a new known exploited CVE | Critical |
| A new critical CVE, or a new CVE that is likely to be exploited (EPSS) | High |
| Devices with a known exploited CVE rose by 25 or more | High |
| A known exploited CVE passed its due date | High |
| SCCM, Intune or Defender was not read, or the run failed | High |
| Other CVEs passed their due date | Medium |
| Other new CVEs, as one alert with a count | Low |
| CVEs fixed on every device | Info |

- Filter by severity, kind and time, or search for a CVE or a device name.
- **Mark as handled** takes an alert off the open count and records who did it. **Show handled** brings it back.
- **Download CSV** saves the alerts shown.
- The first run sets the starting point. Later runs report what changed.

**Watched devices** are your key servers, such as domain controllers. Name them in **Settings > Alerts**, one name or pattern per line, for example `DC*` or `*SQL*`. The Alerts tab then counts the watched devices with a known exploited CVE.

Change the limits in **Settings > Alerts**: the rise in devices, the EPSS score for a high alert, and how many days alerts are kept.

## Send alerts to a SIEM

Bworld Secure can send each new alert to your SIEM or log collector. Fill in **Settings > Send alerts to a SIEM** and select **Send a test alert**.

| Setting | Meaning |
|---|---|
| Send alerts by syslog | After each run, the new alerts go to the SIEM server. |
| SIEM server, Port, Protocol | The syslog collector. Usually port 514, UDP or TCP. |
| Format | CEF for Microsoft Sentinel, ArcSight, QRadar and Splunk. Or JSON. |
| Lowest severity to send | Alerts below it stay on the Alerts tab only. |
| Write alerts to a file | Each alert is one JSON line in `data\alerts.jsonl`, for a SIEM agent that reads files. The file starts again after 5 MB. |

- In CEF, the CVE is in `cs1`, the device in `dhost` and the device count in `cnt`.
- Syslog is not encrypted. Use it inside your own network.
- Demo runs send nothing. A failed send is written to the run log and does not stop the run.

## Code scan

![The Code page: six projects on three computers, with malicious packages, vulnerable libraries, passwords in the code and where the code is kept. Demo data.](docs/img/code.png)

Code scan checks the code projects that people make on company computers. It reads the list of libraries in each project and reports:

| Finding | Meaning |
|---|---|
| Vulnerable library | The project uses a library version with a known vulnerability. The report gives the version to update to. |
| Known exploited | That vulnerability is on the CISA list of vulnerabilities used in real attacks. |
| Malicious package | The project uses a package that is known malware. Remove it and change every password and key that computer used. |
| Password or key in the code | A password, token or private key is written in a file. The value itself is never saved. |

It covers npm, Python, .NET (NuGet), Java (Maven and Gradle), Go, Rust, PHP, Ruby, Dart, Elixir, Swift and GitHub Actions. People do not need to know which one they use.

### Set it up

1. Open **Settings > Code scan**. Switch it on.
2. Fill in **Kit folder** with a shared folder, such as `\\server\share\CodeScan`.
3. Select **Run now**. The run downloads the public library advisories from OSV and writes the kit. The first run downloads about 350 MB and takes several minutes longer.
4. Give people Read on the kit folder, and Modify on its `results` folder only. Then nobody can change the scanner that other people run.

### Three ways to scan

| Who | How |
|---|---|
| One person, their own projects | Open the kit folder and start `Scan my code.cmd`. Pick a project folder. A report opens with every fix, and a ready request for an AI coding assistant. |
| Every computer | Run `powershell -ExecutionPolicy Bypass -File "\\server\share\CodeScan\Scan-Code.ps1" -Discover -Quiet` with your deployment tool. It finds the projects on that computer. |
| Company repositories | List their folders in **Company code folders**. The server scans them in each run. |

The results come back into the kit's `results` folder. The next run reads them, and the **Code** tab shows every project: computer, owner, where the code is kept, and what to fix. A new malicious package or a library with a known exploited CVE also raises a critical alert.

- The scanner is read-only. It changes nothing in a project and sends nothing to the internet.
- The scanner needs only the kit folder. It works on a computer with no internet access.
- A project is a folder with a `.git` folder or a library list, such as `package.json`, `requirements.txt` or a `.csproj` file.
- **Where the code is kept** shows the Git host of each project, for example `github.com`, or that the project has no source control.

### Code pushed outside the company

Name the places where company code may be kept. Bworld Secure then marks every project that is pushed anywhere else, such as a personal account.

1. Open **Settings > Code scan**.
2. Fill in **Approved places for code**, one per line. Include your organisation, for example `github.com/contoso` or `dev.azure.com/contoso`. `*` stands for any text, for example `*.contoso.com`.
3. Save, and select **Run now**.

- The **Code** tab counts these projects, marks the place in red, and has a filter for them.
- A project counts when any place it is pushed to is not approved. A project with two remotes, one of them personal, is marked.
- A new project outside the approved places raises a high alert. More than five at once give one alert, for example after you change the list.
- `github.com` alone approves every account on GitHub. Add the organisation.
- An SSH address can differ from the web address, for example `ssh.dev.azure.com/v3/contoso`. Add both when people use both.

### Find a library, and the list of libraries (SBOM)

Each scan saves the full list of libraries of each project, with versions. When a new flaw in a library makes the news, you know who uses that library in a minute.

- **Find a library** on the **Code** tab: type a part of the name, such as `log4j-core`. Add a version to narrow it, such as `lodash 4.17`. You get every project, computer and owner that uses it, with **Copy computer names** and **Download CSV**.
- Select a project to download all its libraries as CSV, or as an SBOM in CycloneDX form. Many customers and auditors ask for that file.
- The scanner can save the same file: `Scan-Code.ps1 C:\Projects\my-app -Sbom C:\Temp\sbom`.
- A result from a kit older than 1.15.0 has no library list. The project gets one at its next scan.

## Live check

![The Live check page after a check of 60 devices: 1 fixed, 34 still vulnerable, 10 need a restart, 15 gave no answer. Below it, how right SCCM and Defender were. Demo data, the answers are made up.](docs/img/live-check.png)

The inventory in SCCM, Intune and Defender can be hours or days old. The live check asks the devices themselves.

1. Open **Settings > Live check**, tick **Switch on the live check** and select **Save**.
2. Open **Devices**, a vulnerability, or **Fix first**. Filter the list.
3. Select **Check live**. The **Live check** tab shows the answers as they come in.

| Result | Meaning |
|---|---|
| Same as the inventory | The device has the build and versions that the inventory says. The inventory is right. |
| Inventory is old | The device is ahead of the inventory. Often the fix is installed and the source has not caught up. |
| Missed | The device is on an older build or version than the inventory says. |
| No answer | The device is off, not in DNS, or refused access. The row says which. |
| Could not compare | The device answered, but a program was not found in its list, or it is not a Windows device. |

Each device also gets a colour for what it answered itself:

| Colour | State | Meaning |
|---|---|---|
| Green | Fixed | Every line that could be compared has its fix on the device. |
| Red | Still vulnerable | At least one line still needs its fix. |
| Yellow | Restart needed | At least one line still needs its fix, and a restart is waiting. An installed update counts only after the restart. |

Select a tile to show only those devices. Select a row to see each line: what the inventory says, what the device says, and the fixed version.

### Make SCCM catch up

When SCCM differs from a device, the tab shows **Make SCCM catch up**.

1. Select **Download the script**. You get `Ask-SCCM-Client.vbs`.
2. Select **Copy these computer names**.
3. Run the script once for each name: `Ask-SCCM-Client.vbs PC001`. Each run saves `PC001.txt` with the result.
4. Wait about an hour. Then select **Run now**, and check the devices live again.

The script asks the SCCM client to run four of its own actions: Discovery Data Collection, Hardware Inventory, Software Updates Scan and Software Updates Deployment Evaluation. It installs nothing and restarts nothing. Bworld Secure does not run the script. You do.

The tab also shows **how right each source was**, such as "SCCM: 94 of 100 devices the same".

| Question | Answer |
|---|---|
| What does it read? | The Windows build, the installed updates, the installed programs, and whether a restart is waiting. Nothing else. |
| Does it change a device? | No. It runs nothing on a device and starts no service. It reads the registry through WMI, so the Remote Registry service is not needed. |
| How does it connect? | First a ping, or port 135 where ping is blocked. Then WMI (DCOM), as the account that runs Bworld Secure. |
| What access does it need? | That account needs administrator rights on the devices. The firewall must allow WMI from the server. |
| How fast is it? | 30 devices at once. A device that is off costs about 2 seconds. A device that answers takes a few seconds. |
| How many devices? | 500 in one check by default. Change it in **Settings > Live check**. |
| What if a device hangs? | The check gives it up after 4 minutes and goes on. The device shows as **WMI hangs**. Later checks leave it out and show it as **Not asked**. Select **Ask them now** on the Live check tab to try those devices again. See [Find the devices where WMI is broken](#find-the-devices-where-wmi-is-broken). |
| Does it change the counts? | No. The live result is shown beside the inventory. Counts and reports keep using the sources. |

Tell your security team before a large check. One server that asks hundreds of devices over WMI can look like an attack to their tools.

With demo data the devices do not exist, so the answers are made up. The page says so.

## Custom checks

Ask a list of devices your own questions. The server asks each device directly and shows the answers in one table.

![The Custom checks tab: computer names, three check sets, and a table with Pass or Fail for each check. One row is open. Demo data.](docs/img/custom-checks.png)

1. Open **Settings > Live check**, tick **Switch on the live check** and select **Save**.
2. Open the **Custom checks** tab.
3. Under **1. Devices**, type or paste the computer names. Or open **Devices**, filter the list and select **Custom checks**.
4. Under **2. What to ask**, select **Run** beside a check set.
5. Select a row for the full answer.

### What a check reads

| Type | It reads | Example |
|---|---|---|
| Registry | One value, or whether a key is there. `HKEY_LOCAL_MACHINE` or `HKEY_USERS`. | `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, value `UBR` |
| File or folder | Whether it is there, its version, its size and its date | `C:\Windows\CCM\CcmExec.exe` |
| File or folder in every user profile | In how many profiles it is, and in which | `C:\Users\*\AppData\Local\Microsoft\Teams\Update.exe` |
| Service | The state, the start type and the account | `wuauserv` |
| WMI | The properties you name, from one class, with a filter | `Win32_LogicalDisk`, `FreeSpace`, `DeviceID='C:'` |
| Event log | The newest events of one log, by source, event ID, level and days | `System`, ID 41, the last 7 days |
| Text log file | The last lines of a file, or only the lines with a text | `C:\Windows\CCM\Logs\WUAHandler.log` |

### Pass and Fail

A check can have a rule. Without a rule it only shows the answer.

| Rule | Compared with |
|---|---|
| Must exist, Must not exist | The key, the value, the file, the service, or a WMI row |
| Must be equal to, Must not be equal to, Must contain | Registry: the value. File: the version. Service: the state. WMI: the first property of the first row. |
| Must be at least, Must be at most | The same. Versions and numbers compare as numbers. |
| Any rule on an event log or a log file | The number of events, or the number of lines found. "Must be equal to 0" means none. |

### Check sets

A check set is a list of up to 12 checks with a name. Select **New check set**, or **Edit**, **Copy** or **Delete** beside a set.

Three example sets come with Bworld Secure: **Patch health**, **SCCM client** and **Classic Teams leftovers**. They are examples. Change them to fit your network.

**Classic Teams leftovers** finds what stays of classic Microsoft Teams on a device. It has two checks, and both must say Pass:

| Check | It looks at | Fail means |
|---|---|---|
| No classic Teams in a user profile | `C:\Users\*\AppData\Local\Microsoft\Teams\Update.exe` | One or more profiles still hold classic Teams. Open the row to see which. |
| No Teams Machine-Wide Installer | `C:\Program Files (x86)\Teams Installer\Teams.exe` | The installer is still there. It puts classic Teams back for each new user. |

The steps to remove both are in **Fix first**, under **Remove Microsoft Teams Classic** and **Get the fix**.

![A run of the check set Classic Teams leftovers on 15 devices. Each device has Pass or Fail for the two checks. One row is open and lists the two user profiles that still hold classic Teams. Demo data.](docs/img/custom-checks-teams.png)

**A `*` in a path** works in one place only, in a file check: `C:\Users\*\` stands for every user profile. **Must not exist** passes when no profile has the path.

![The editor of the check set SCCM client: a service, a file version and two log files](docs/img/custom-checks-editor.png)

### Find the devices that are on first

1. Add all the names.
2. Select **Only test which devices answer**. It asks no question.
3. Select **Use the devices that answered**.
4. Run a check set on those.

### Find the devices where WMI is broken

One device with broken WMI can hold up a run. Test WMI first.

![A WMI health test: four timed steps for each device, with Healthy, WMI problem or WMI hangs. One row is open and says what to try. Demo data.](docs/img/wmi-health.png)

1. Add the names.
2. Select **Test WMI on these devices**.
3. Read the **Answer** column: **Healthy**, **WMI problem** or **WMI hangs**.
4. Select **Use the healthy devices**, and run a check set on those.
5. Select **Export the fix list** for a CSV of the other devices, with what to try on each.

The test does four small reads and times each one.

| Step | It reads |
|---|---|
| Connect to WMI | A ping, port 135, then a connection to `root\cimv2` |
| Read the Windows name | `Win32_OperatingSystem` |
| Read one registry value | The Windows build, through `StdRegProv` |
| Read one service | `Win32_Service`, the service `Winmgmt` |

| Answer | Meaning |
|---|---|
| Healthy | All four steps answered. |
| WMI problem | A step gave an error. The row has the name of the error, its code and what to try. |
| WMI hangs | A step did not answer within the time limit. The test gave the device up and went on. |

The time limit is 30 seconds for one device. Change it in **Settings > Live check > WMI health test: longest wait for one device**.

**Devices that hung are left out next time.** Bworld Secure keeps a list of them in `data\livechecks\hung.json`. A later health test, check set or Live check shows them as **Not asked**. Tick **Ask devices that hung before** to try them again. A device that answers as healthy leaves the list. **Copy their names** and **Clear this list** are beside the tick box.

### Questions

| Question | Answer |
|---|---|
| Does it change a device? | No. It runs nothing on a device, starts no service and writes no file. |
| What if a device hangs? | The run gives it up and asks the next one. The limit is 30 seconds in the WMI health test, and 5 minutes for a check set. The device shows as **WMI hangs**. |
| How does it connect? | A ping, or port 135. Then WMI (DCOM), as the account that runs Bworld Secure. A text log file is read over the administrator share (`C$`), port 445. |
| What access does it need? | That account needs administrator rights on the devices. |
| Which computers can I ask? | Any computer name. To allow only devices from the results, clear **Allow computers that are not in the results** in **Settings > Live check**. |
| Who can use it? | Administrators of Bworld Secure. A viewer does not see the tab. |
| What is kept? | The last run of each check set, and the list of devices that hung, in `data\livechecks`. A new run of a set replaces the old one. |
| How much does one check return? | Up to 200 events or 200 log lines, and up to 50 WMI rows. A log file is read from its last 256 KB. |
| Which event logs? | The classic logs, such as System, Application and Security. |
| Can a path have a wildcard or `%windir%`? | No. Use a full path, such as `C:\Windows\notepad.exe`. |

With demo data the devices do not exist, so the answers are made up. The page says so.

## AI help: plan and runbook

![A plan for approval and the start of a runbook, written by a local model for one Fix first action](docs/img/ai-runbook.png)

The order is: run, pick, plan, runbook. The run finds what is wrong. You pick what to repair. An AI model of your choice then writes two things for it, from what the run found. It is off until you switch it on.

| Step | Who it is for | What you get |
|---|---|---|
| **Plan** | The managers who approve the change | What the run found, why it matters, what will be done, what people will notice, whether a restart is needed, what can go wrong, how it is undone, and when it worked. Plain words, no commands. |
| **Runbook** | The technicians who do the work | The complete how-to for that plan, in five parts: Prepare, Test on one device, Roll out, Check, Undo. Every step has a result you can see or measure. It ends with **Done when**. |

1. Open **Settings > AI help**. Pick the company under **AI company**: a local model, Claude, OpenAI, Gemini, DeepSeek, Grok or another. Fill in the model name and the key, and select **Test the AI model**.
2. Tick **Switch on AI help** and select **Save**.
3. Select **Run now**, and wait for the run to finish.
4. Open **Fix first** and select the action you want to repair. Or open one vulnerability.
5. Select **Write a plan**. Read it. **Copy the plan** gives plain text. **Download the plan** saves a document with your logo and colors, and lines for the approval signatures. **Download the slides** saves the same plan as a PowerPoint file for the approval meeting.
6. When the change is approved, select **Write the runbook**.
7. **Copy the runbook** or **Download the runbook** for the technicians. The download is a document with your logo, the commands and a check box for each **Done when** line.

| Question | Answer |
|---|---|
| What is sent to the AI model? | What the run found: the product, the installed and fixed versions, the update number, the number of devices, how many are servers, the Windows versions and which source lists them. Also the public facts of the CVEs, and the tools to roll out with. |
| What is never sent? | Device names, user names, serial numbers, sites, departments, your company name and your settings. The full list is in [What goes to the AI model](#what-goes-to-the-ai-model). |
| Is the plan the same for everyone? | No. It is written for your findings. The line **What the run found** comes from the run, not from the model. |
| What if the next run finds something else? | The page says the plan is out of date. Select **Write the plan again**. A lower device count alone does not do this, so a plan stays good during the roll-out. |
| Does a plan follow the device filters? | No. A plan covers every device that the run lists for the action or the vulnerability. |
| Can it stay on my network? | Yes. Use a local model, such as Ollama or LM Studio. Then nothing leaves your network. |
| Which AI models work? | Any address that speaks the OpenAI chat format, and Claude from Anthropic. **Settings > AI help** fills in the address for the companies in [AI companies](#ai-companies). |
| Does the AI decide what is vulnerable? | No. Matching, counts and "fixed" still come from the run. The last **Done when** line is the device count from Bworld Secure. |
| Can it change a device? | No. It writes text. A person runs each step. |
| Is the text always right? | No. An AI model can be wrong. Check each command and each version against the vendor advisory before you use it. |
| Does each view cost money? | No. A plan and a runbook are saved in `data\ai-notes.json` and shown again. **Write it again** asks the model again. |

### AI companies

Pick a company under **AI company** in **Settings > AI help**. The address is filled in. Then type the key, select **Show the models** to pick a model, and select **Test the AI model**.

| Pick the company | Pick the model |
|---|---|
| ![Settings, AI help: Google (Gemini) is picked under AI company, and the address of Gemini is filled in](docs/img/ai-company.png) | ![Settings, AI help: after Show the models, a list named Models is under the button. One model is picked and its name is in the field Model name](docs/img/ai-models.png) |

| Company | Address that is filled in | Key |
|---|---|---|
| Ollama (local model) | `http://localhost:11434/v1` | None |
| LM Studio (local model) | `http://localhost:1234/v1` | None |
| Anthropic (Claude) | Not used | From Anthropic |
| OpenAI (ChatGPT models) | `https://api.openai.com/v1` | From OpenAI |
| Microsoft Azure OpenAI | `https://YOUR-RESOURCE.openai.azure.com/openai/v1` | Of your Azure OpenAI resource |
| Google (Gemini) | `https://generativelanguage.googleapis.com/v1beta/openai` | From Google AI Studio |
| DeepSeek | `https://api.deepseek.com/v1` | From DeepSeek |
| xAI (Grok) | `https://api.x.ai/v1` | From xAI |
| Mistral | `https://api.mistral.ai/v1` | From Mistral |
| Cohere | `https://api.cohere.ai/compatibility/v1` | From Cohere |
| Perplexity | `https://api.perplexity.ai` | From Perplexity |
| Groq | `https://api.groq.com/openai/v1` | From Groq |
| Cerebras | `https://api.cerebras.ai/v1` | From Cerebras |
| Together AI | `https://api.together.xyz/v1` | From Together AI |
| Fireworks AI | `https://api.fireworks.ai/inference/v1` | From Fireworks AI |
| OpenRouter | `https://openrouter.ai/api/v1` | From OpenRouter. One key reaches many companies. |

- **Model name:** select **Show the models**. Bworld Secure asks the company for its list, the newest first when the company gives dates. Pick one to fill in the name. Fill in the key first, because most companies only answer with a key.
- **No list:** a few companies give no list. Then type the model name as the company lists it.
- **Azure OpenAI:** replace `YOUR-RESOURCE` with the name of your resource. The model name is the name of your deployment.
- **Another company:** pick **Other**, and type its OpenAI-type address. The address must end before `/chat/completions`.
- **What each company gets** is the same for all of them. See [What goes to the AI model](#what-goes-to-the-ai-model). Each company has its own rules for how long it keeps a request. Check them before you pick a cloud model.

### What goes to the AI model

This part is for anyone who must decide if AI help may be switched on.

A request goes out only when an administrator selects **Write a plan** or **Write the runbook**. Each click sends one request, for one vulnerability or one Fix first action. Nothing is sent in the background, and nothing is sent while AI help is off.

**Sent with each request:**

| What | Example |
|---|---|
| Public facts of the CVE | ID, title, description, severity, CVSS score, CISA action and due date, KB numbers |
| The product and its versions | "Microsoft .NET", installed version 6.0.8.0, what to do, the update number |
| Device counts | 97 devices, 0 servers, 97 workstations, and the number of possible matches |
| Counts for each source | "SCCM 90", "Defender 97" |
| Windows version names with counts | "Windows 11 Version 25H2: 60". Six names at most. |
| Roll-out tools | "SCCM" and "Intune", from the sources that are switched on |
| Date and time of the run | 2026-12-30, 11:14 |
| Writing style | The words in **How the organization writes**, when you filled them in |

A runbook request also holds the plan text that the model wrote before.

**Never sent:**

- Device names, user names, owners and serial numbers
- Sites, departments, organizational units and SCCM collection names
- The organization name and the logo
- Server names, tenant IDs, settings, keys and secrets

**What to know before you decide:**

| Point | Detail |
|---|---|
| Local or cloud | With a local model, such as Ollama or LM Studio, the request stays on your network. With a cloud model, the items in the table above go to that provider. |
| Product names | The product name comes from the matched software. It is normally a public name, such as "Google Chrome". |
| The brand guide button | **Read the brand guide with the AI model** is a separate request. It sends the text you paste, 20,000 characters at most. Paste nothing private there. |
| Who can send | Administrators only. A viewer has no AI help and cannot use the saved key. |
| The key | It is stored encrypted. It goes to the AI address only, and a redirect is not followed. |
| The answer | It is saved as text in `data\ai-notes.json`. It is never run, and it never changes a count or a match. |
| API and MCP | That is a different feature. A key has masked names by default: device names are replaced and user names are left out. An AI assistant gets the real names only when you switch its key to **Real names**. See [API and MCP](#api-and-mcp). |

To check this yourself, read `Get-VdAiFacts` in `lib\Ai.ps1`. It builds everything that a request holds. The security review has the same list: [docs/Security-Review.md](docs/Security-Review.md).

### The plan as slides

![Six slides made from one plan, with a made-up company logo and colors](docs/img/plan-slides.png)

**Download the slides** makes a PowerPoint file from the plan. It has the same words as the plan, so nothing new is asked of the AI model.

| Slide | What is on it |
|---|---|
| Cover | Your logo, the organization name, the action and the date |
| Summary | The request in a few lines, and the numbers of the scan: devices, vulnerabilities, known exploited |
| Why it matters | The reason, and what helps until the change is done |
| What will be done | The steps. More than six steps go on a second slide |
| What to expect | What people will notice, the restart, what can go wrong, and how it is undone |
| Approval | When it worked, and lines for the signatures |

Every text is a normal text box, so you can edit the file in PowerPoint. The file is made in the browser.

A runbook is refused when a step has no result, or when the Test, Roll out or Check part is missing. Select **Write the runbook again**, or use a larger model. With one device, the Test part is left out.

## API and MCP

![The API page: the status, the two addresses, and two keys, one with real names and one with masked names. Demo data.](docs/img/api.png)

Your other tools and your AI assistant can read Bworld Secure data. It is off until you switch it on, and it is read-only.

| Door | For | You get |
|---|---|---|
| API | Power BI, Excel, a SIEM, a ticket tool, your own scripts | A list, as JSON or CSV |
| MCP | AI assistants, such as Claude or GitHub Copilot | An answer to a question in plain words |

1. Open **Settings > API and MCP**, tick **Switch on the API and MCP address** and select **Save**.
2. Open the **API** tab and select **Make a key**. Copy the key. It is shown once.
3. Copy an example from the tab into your tool. The examples hold your address and your new key.

Then ask your assistant, for example, *"What should we patch first this week?"* or *"Which servers still have a known exploited vulnerability?"*

| Question | Answer |
|---|---|
| Who can connect? | Only programs on the Bworld Secure computer, until you tick **Answer on the network**. Then other computers connect over HTTPS. |
| What can a key read? | Only what you tick: vulnerabilities and devices, alerts, code scan. |
| Do names go to the AI? | You pick for each key: **Masked names** or **Real names**. Masked is the default: devices show as `device-1a2b3c4d5e` and user names are left out. Switch a key at any time on the **API** tab. |
| Which AI tools work? | Any tool that speaks MCP. The **API** tab has examples for Claude Code, Claude Desktop, VS Code with GitHub Copilot, Cursor, Windsurf, Cline, Gemini CLI and LM Studio. A bridge file covers tools that start a program. Tools with no MCP use the OpenAPI description. |
| Can it change anything? | No. There is no path that changes a setting, a device or a deployment. |
| Where is the help for people who connect? | Open the API address in a browser. That page has the steps and examples, and holds no data. |

The full guide is in [docs/API.md](docs/API.md).

## This computer

Bworld Secure can check the computer it runs on. You need no SCCM, Intune or Defender for this.

1. Open **Settings > This computer**.
2. Tick **Read this computer**.
3. Select **Test this computer**. The message shows the Windows build and the number of programs.
4. Select **Save settings**, then **Run now**.

| Question | Answer |
|---|---|
| What does it read? | The Windows build, the installed programs and the serial number. |
| What does "Ask Windows Update what is missing" do? | It searches for updates this computer still needs. It installs nothing. |
| Where is the list of missing updates? | In the run log, in lines that start with "This computer: missing". |
| Can I use it with SCCM or Intune? | Yes. The computer is joined with its SCCM or Intune record by serial number or name. |
| Does it change the computer? | No. |

## Data checks

After each run, Bworld Secure checks its own data. A yellow box at the top of the page warns when:

- a source returned no devices
- SCCM or Intune returned no installed software
- many Windows devices report no patch level
- more than half the devices were not seen lately
- apps were read but none matched

## Run log for support

When you ask for help, send the run log. **Settings > Run log for support** makes a copy that is safe to share.

1. Pick a run, or leave it on **Last run**.
2. Select **Show cleaned run log**.
3. Read the text.
4. Select **Copy** or **Download**.

The copy starts with the time each step took. In the log, these are replaced by labels such as `<sql-server>`:

- the SQL server, database names, proxy, mail server, tenant ID and other values from your settings
- this server's name, your domain and your user name
- any other mail address, account, ID, IP address, file share, local path and internal web address

Bworld Secure sends the log nowhere. Read it before you share it, because no cleaning is perfect.

## Check a computer

Each CVE page has a **Download detection script** button. The script checks named computers for that one CVE. It only reads.

1. Download the script, for example `Detect-CVE-2026-21001.ps1`.
2. Unblock it: `Unblock-File .\Detect-CVE-2026-21001.ps1`
3. Check one computer: `.\Detect-CVE-2026-21001.ps1 PC001`
4. Check a list: `Get-Content computers.txt | .\Detect-CVE-2026-21001.ps1 | Export-Csv results.csv -NoTypeInformation`

Run it from your own computer as an administrator of the computers you check. Add `-Credential (Get-Credential)` to use another account.

### Where PowerShell is blocked

The **Download VBScript version** button gives the same check as a .vbs file, for example `Detect-CVE-2026-21001.vbs`. It gives the same answers as the PowerShell script.

| To check | Do this |
|---|---|
| This computer | Double-click the file. One message shows the result. |
| This computer, as text | `cscript //nologo Detect-CVE-2026-21001.vbs` |
| Another computer, from a tool that starts one script per computer | `Detect-CVE-2026-21001.vbs PC001` |
| Other computers, as text | `cscript //nologo Detect-CVE-2026-21001.vbs PC001 PC002` |
| A list | `cscript //nologo Detect-CVE-2026-21001.vbs /list:computers.txt > results.csv` |

- With a computer name, the script saves the result as `<computer name>.txt` in its own folder and opens no window. Add `/out:C:\Results` for another folder, or `/nofile` to save no file.
- With cscript, the output is also printed as CSV: ComputerName, CVE, Status, Details, Windows.
- `Detect-CVE-2026-21001.vbs /merge` puts every result file of the folder in one file, `All-results.csv`. Its columns are ComputerName, CVE, Status, Fix, Windows, Details. Vulnerable computers come first. `/merge:C:\Results` reads another folder.
- **Read result files** on the CVE page reads the same .txt files in the browser. It lists the computers by what fixes them, with **Copy names** for each fix and **Download as one file**. The files are not sent anywhere.
- It reads other computers through WMI, as the account that runs it. It has no option for another account.
- The exit code is the worst result: 0 not vulnerable or not affected, 1 vulnerable, 2 check, 3 no connection.
- VBScript is an optional feature on new Windows 11 versions, and Microsoft plans to remove it. If the file does not start, VBScript is not installed on that computer.

### What the scripts read

The PowerShell script connects with PowerShell remoting (WinRM). If WinRM is off, it uses WMI instead. The VBScript version always uses WMI. They read:

| What | Used for |
|---|---|
| Windows build and patch level (UBR) | Windows CVEs. It compares the build with the first build that has the fix (Microsoft), or with NVD's affected builds for older CVEs. |
| Installed programs | App CVEs. It compares the version with NVD's affected version ranges, and with the versions Defender flagged. |
| Installed updates | Office, .NET, SQL and other Microsoft CVEs. It looks for the KBs that fix the CVE. |

Each computer gets one line with a status:

| Status | Meaning |
|---|---|
| Vulnerable | The computer has a vulnerable version. Details says which one and what to install. |
| Not vulnerable | The affected software is there, and it has the fix. |
| Not affected | None of the affected software is on the computer. |
| Check | The script cannot decide, for example when NVD gives no version range. Details says why. |
| No connection | WinRM and WMI both failed. Details has the errors. |

The rules inside the script come from the data of the last run. Download it again after a new run to get new fixes.

Every list has an **Export CSV** button and a **Columns** button. Use **Columns** to show or hide columns, including extra ones such as serial number, model, SCCM collections, CISA due date and Microsoft KBs. Your choice is saved in this browser. **Default** puts the columns back. The CSV export always has every column.

## Management report

Open the **Report** tab. The report uses the device filters at the top of the page.

- **Summary:** devices with a known exploited vulnerability, Windows patch level, overdue CISA items, and how many devices the top 10 actions clear.
- **Where we are:** Windows patch status, the products behind the exposure, the trend over time, and coverage gaps.
- **Where we need to go:** each measure against its target, and the action plan in priority order.

Export options:

- **Print or save as PDF:** prints only the report. Choose "Save as PDF" as the printer.
- **Download report (HTML):** one file with no scripts. It opens in any browser and can go in an email.
- **Download data (CSV):** the numbers, targets and actions for Excel.
- **Copy summary:** plain text for an email or a chat message.

Set the organization name, your name, the targets and the fix-time targets in **Settings > Management report**. The trend chart appears once there are two or more daily runs.

### Your logo and colors

![A change plan with a made-up company logo and colors, and lines for approval](docs/img/brand-plan.png)

The report, the plan and the runbook can carry your brand. Open **Settings > Management report**.

| Field | What it does |
|---|---|
| **Logo** | PNG or JPEG. Shown at the top of each document. The picture is made smaller and saved with the settings. |
| **Main color** | The top line and the headings. |
| **Second color** | The number tiles of the report. |
| **Font** | Arial, Calibri, Georgia, Times New Roman or Verdana. |
| **How the organization writes** | A few words, such as "plain, direct, no hype". The AI model writes new plans and runbooks that way. |
| **Company website** | Only read when you select **Read the colors from the website**. |

There are three ways to fill in the fields. Each one only fills in the form. Check the values, then select **Save settings**.

| Button | What happens | What leaves this computer |
|---|---|---|
| **Take the colors from the logo** | The page reads the two main colors from the logo picture. | Nothing. |
| **Read the colors from the website** | Bworld Secure reads the home page and up to five of its style sheets, and picks the two most used brand colors. | One read of the public website you filled in. |
| **Read the brand guide with the AI model** | Paste the text of the brand guide. The AI model fills in the colors, the font and how the organization writes. Needs **Settings > AI help**. | The pasted text goes to your AI model. With a local model it stays on your network. |

Leave the fields empty for the standard look.

## Security

- **Network:** nothing listens on the network unless you switch on the API and tick **Answer on the network**. The page refuses requests from other computers, from other websites and with any host name except `localhost` or `127.0.0.1`.
- **Live check and Custom checks:** off by default. When you use them, the server connects to the devices you picked, over WMI, and only reads. A text log file check also reads over the administrator share.
- **AI help:** off by default. When you use it, the server sends what the run found (product, versions, device counts) and public CVE facts to the AI address you set. No device name, user name or serial number is sent. See [What goes to the AI model](#what-goes-to-the-ai-model).
- **API and MCP:** off by default, read-only, on its own port, with a key for each tool. The page and its Settings cannot be reached through it. See [docs/API.md](docs/API.md).
- **Sign-in:** the page asks Windows who opens it. Only the account that runs Bworld Secure gets in, plus the Windows groups you name. See [Who can open the page](#who-can-open-the-page).
- **Actions:** saving settings, tests, runs, updates and the scheduled tasks need a POST from the page itself, from an administrator.
- **Updates:** only when someone presses the button. Every script is checked first, and the old files are backed up.
- **Secrets:** encrypted for the Windows account that saved them. Sign in as the run account to enter them. Another account must enter them again.
- **Folder:** on start, Bworld Secure locks its folder to SYSTEM, Administrators and your account.
- **SQL:** the connection is encrypted and the SQL server certificate is checked. Tick **Trust the SQL server certificate** only for a self-signed certificate.

The full review for a security team is in [docs/Security-Review.md](docs/Security-Review.md).

## Who can open the page

| Administrator | Viewer |
|---|---|
| ![The page for an administrator, with all five menu groups. Demo data.](docs/img/roles-admin.png) | ![The page for a viewer: no Ask devices group, and no Settings or API tab. Demo data.](docs/img/roles-viewer.png) |

The page asks Windows who you are. The browser signs in with your Windows account. Bworld Secure keeps no accounts and no passwords.

The top right of the page shows your Windows account and your role.

| Role | Who | What they can do |
|---|---|---|
| Administrator | The account that runs Bworld Secure, and the members of the **Administrators group** | Everything |
| Viewer | The members of the **Viewers group** | Read, filter and export the lists and the report |
| Nobody | Every other account | Nothing. The page says who to ask |

A viewer has no Settings, no **Run now**, no accepted risks, no Live check, no Custom checks, no API tab and no AI help. A viewer cannot use a saved AI key.

Set it up in **Settings > This page**:

1. Type a Windows group in **Administrators group**, **Viewers group** or both. For example `CONTOSO\Vulnerability Readers`.
2. Select **Check the groups**. Windows answers if it knows the names.
3. Select **Save settings**.

With no group, only the account that runs Bworld Secure gets in.

What each role sees:

| Tab or button | Administrator | Viewer |
|---|---|---|
| Vulnerabilities, Fix first, Possible, Devices, Products, Groups, Coverage | Yes | Yes |
| Filters, column choices, Copy and Export | Yes | Yes |
| Report and evidence: print, HTML and CSV | Yes | Yes |
| Alerts and Code | Yes | Yes, to read |
| Mark an alert as handled | Yes | No |
| Plan, Runbook and slides (AI help) | Yes | No |
| Accept a risk | Yes | No |
| Check live, and the Live check tab | Yes | No |
| Custom checks | Yes | No |
| API tab | Yes | No |
| Settings, Run now, Update | Yes | No |

Good to know:

- Open the page as `http://localhost:5525`. Edge and Chrome sign in there with no password box. At `http://127.0.0.1:5525` the browser asks for your Windows name and password. Firefox may also ask.
- The page still answers only on the server. A viewer must be able to sign in to the server. For people who cannot, use the [read-only copy](#read-only-copy-for-other-people).
- Use a normal group. Do not use the local **Administrators** group: Windows leaves it out for a browser that is not run as administrator.
- The log records who saved the settings and who asked the AI model for a plan or a runbook.
- To let every account on the server in, as before version 1.30.0, untick **Ask Windows who opens the page**.

## Scheduled run

In **Settings > Data collection > Scheduled run**, pick how often and a start time. Then select **Turn on scheduled run**. This creates the scheduled task `Bworld Secure - Collect` for your account.

- **Once a day** is the default. You can also run every 12, 8, 6, 4 or 2 hours, or every hour.
- Each run reads SCCM, Intune and Defender again. Run more often only if the DBA agrees to the extra reads.
- Enter your Windows password if it should also run while you are signed out. Bworld Secure passes the password to Task Scheduler and does not keep it.
- The feeds do not slow a frequent run much. NVD is downloaded at most every 4 hours, and the Microsoft data is read again only when Microsoft changes it.

## Run without a window

By default, Bworld Secure runs while its PowerShell window is open. To run it with no window:

1. Open **Settings > Run without a window**.
2. Optional: enter your Windows password. Then it starts with the server, also when nobody is signed in. Without the password, it starts when you sign in.
3. Select **Start by itself, without a window**.
4. Close the PowerShell window. The page comes back within 15 seconds.

This creates the scheduled task `Bworld Secure - Page`. The page still answers only on the server itself. `Start Bworld Secure.cmd` now only opens the browser. To stop Bworld Secure, select **Stop Bworld Secure now** in the same place.

You can also run a collection from a PowerShell window:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File D:\Tools\BworldSecure\Collect.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File D:\Tools\BworldSecure\Collect.ps1 -Demo -DemoSize 5000
```

## Update

Open **Settings > Updates** and select **Check for update**. When a newer version is ready, select **Update to (version)**.

Bworld Secure then does this:

1. Gets the new files and checks every script for errors. If one has an error, nothing changes.
2. Saves a copy of the current files in `data\update\`. It keeps the last 3 copies.
3. Copies the new files. It never changes `config.json` or `data\`.
4. Restarts the page in the same window. The page reloads by itself.

Select **Go back to (version)** to undo an update. The button goes back one version each time.

Pick where updates come from in **Get updates from**:

| Source | Example | What it needs |
|---|---|---|
| GitHub | `weellio/bworld-secure` | Outbound HTTPS to `api.github.com` and `codeload.github.com`. No token is needed for this public repository. A private copy needs a fine-grained token with read-only access to Contents. |
| A folder of program files | `\\fileserver\tools\BworldSecure` | Read access for the run account |
| A .zip file, or a folder of them | `\\fileserver\tools\BworldSecure-zips` | Read access. In a folder, the newest zip is used. |

With GitHub as the source, **Install from GitHub** picks what you get:

| Choice | What you get |
|---|---|
| Published releases | The newest release. Each release has passed the automatic checks. This is the default. |
| The newest code on the branch | The newest code on the branch in **GitHub branch**. It can be between releases. |

The update installs the exact code that **Check for update** showed. After an update, **Settings > Updates** and the log show the GitHub commit and the SHA-256 of the downloaded zip file. Put them in your change record. They show which code was installed. They do not prove who wrote it.

Updates run only when you press the button. A run in progress blocks the update. **Check for update** also shows what is new in each version, from `CHANGELOG.md`.

### Signed scripts

If your servers only run signed scripts, fill in **Code-signing certificate thumbprint** in **Settings > Updates**. The certificate must be in your personal or the computer certificate store, with its private key. Select **Sign scripts now** to sign every script. After each update or go back, Bworld Secure signs the scripts again by itself.

## Read-only copy for other people

The page answers only on the server. To let other people see the results, turn on **Settings > Read-only copy for other people**.

1. Make an empty folder on a file share, for example `\\fileserver\reports\BworldSecure`.
2. Give the account that runs Bworld Secure Modify rights on it.
3. Give read access only to the people who may see device names and user names.
4. Enter the folder in **Folder**, tick **Write a read-only copy after each run**, and save.
5. Select **Write the copy now** to test it.

People open `Bworld Secure.html` in that folder. They get every tab except Settings, with filters, exports and the report. They cannot start a run or change anything.

- The copy holds the page and the results. It holds no settings, no passwords and no logs.
- Bworld Secure writes only its own files in that folder. It refuses a folder that already has other files.
- Demo results are never copied.
- If the folder cannot be written, the run still finishes. The log says why, and the problem email is sent when it is on.

## Files

| Path | What |
|---|---|
| `Start Bworld Secure.cmd` | Starts the page and opens your browser |
| `Serve.ps1` | The local web server (localhost only) |
| `Collect.ps1` | One collection run: feeds, sources, matching, results |
| `LiveScan.ps1` | One live check: asks the devices and compares the answers |
| `LiveChecks.ps1` | One run of custom checks: asks the devices your own questions |
| `Api.ps1` | The API and MCP address, when you switch it on. Read-only, on its own port. |
| `lib\` | Feeds, SCCM, Intune, Defender, matching, alerts, support, read-only copy and demo code |
| `web\` | The page |
| `config.json` | Settings, created on first save. Secrets are encrypted with Windows DPAPI for your account only. Only Administrators, SYSTEM and your account can open the file. |
| `data\latest.js` | Results of the last run |
| `data\history.json` | Daily totals for the trend line |
| `data\age.json` | When each CVE was first found and fixed, for due dates and time to fix |
| `data\accepted.json` | Accepted risks |
| `data\accepted-log.json` | Every change to the accepted risks: who, when and the old end date |
| `data\fixes.json` | The device count of each fix at the last run, and the fixes you follow with their count at each run |
| `data\os-months.json` | The Windows build that each monthly release needed, kept for three years, for the months behind count |
| `codescan\` | The code scanner that goes into the kit |
| `data\codepack\` | Library advisories, made from the OSV downloads in `data\cache\osv\` |
| `data\code.json` | Code scan results for the Code tab |
| `data\code-libs.tsv` | Every library and version, with the projects that use it |
| `data\events.json` | The alerts, kept for 90 days by default |
| `data\alerts.jsonl` | Alerts for a SIEM agent, when that setting is on |
| `data\livescan.json` | The result of the last live check |
| `data\livechecks` | Your check sets, and the last run of each set |
| `data\ai-notes.json` | The plans and runbooks that the AI model wrote, when AI help is on |
| `data\api-keys.json` | The hashes of the API keys, and the secret for masked names. No key is stored. |
| `data\api-requests.log` | Every API and MCP request: when, which key, from which address, and what was asked |
| `data\digest.json` | Totals from the last email summary, to show what changed |
| `data\cache\` | Last good copy of each feed |
| `data\logs\` | Run logs, last 30 kept |
| `data\update\` | Backup copies from the last 3 updates |
| `CHANGELOG.md` | What changed in each version |
| `docs\` | First-run checklist, how it works, troubleshooting, and the request, review and notice templates |
| `tests\` | Unit checks, repository checks, script analyzer and browser tests |

## Tests

| Test | Command | What it checks | Needs |
|---|---|---|---|
| Unit checks | `powershell -NoProfile -ExecutionPolicy Bypass -File tests\Run-Tests.ps1` | Version compare, app name matching, version ranges, product names, device joining, JSON, secret encryption, the cleaned run log, the read-only copy, update settings, the API keys, masked names and MCP messages, and the live check comparison | Nothing |
| Repository checks | `powershell -NoProfile -ExecutionPolicy Bypass -File tests\Check-Repo.ps1` | Script syntax, plain ASCII, needed files, the version number, and that the page loads no file from another site | Nothing. Node.js adds a syntax check of the page scripts. |
| Script analyzer | `powershell -NoProfile -ExecutionPolicy Bypass -File tests\Invoke-Lint.ps1` | PSScriptAnalyzer errors | Installs PSScriptAnalyzer for your user |
| Browser tests | `python tests\Browser-Tests.py` | Every tab, the Settings checks, the requests the page must refuse, the API and MCP address, the Live check tab, and the read-only copy | Python, Playwright, and results in `data\` (it makes demo results when there are none) |

GitHub runs all four on every change. The browser tests never save settings and never make a scheduled task. They make one API key, use it on this computer only, and remove it.

## Limits

- Linux and other non-Windows devices get app matches only from Defender.
- The NVD check covers known exploited CVEs and recent critical and high CVEs, not all of NVD. Change the window in **Settings > General**.
- Microsoft data covers the last 3 monthly releases by default. Older Windows CVEs that CISA lists as exploited are still checked through NVD.
- Months behind counts back as far as Bworld Secure has data: 3 months on the first run, and one more with every month it runs.
- End of support covers the products in its list. Software that is not in the list has no row, also when its vendor has ended support.
- Alerts compare one run with the run before. Something that appears and goes between two runs is not seen.
- The read-only copy has no Alerts tab, no Code tab, no API tab, no Live check tab and no Custom checks tab.
- Custom checks are not tested yet against devices on a real network. They were run against the computer that Bworld Secure runs on.
- The WMI health test is not tested yet against a device where WMI really hangs. The time limit was tested with a made-up device that never answers.
- Custom checks read the classic event logs only, not the logs under Applications and Services.
- The live check reaches only Windows devices that the server can reach. Laptops off the network and devices managed only by Intune will often give no answer.
- The live check compares what the inventory lists for a device. It does not search a device for software that the inventory never saw.
- A missing update (KB) that a newer update replaced still shows as missing in the live check. The Windows build line is the reliable one.
- A program installed for one user only is not in the list that the live check reads.
- The API answers from the last run. It does not start a run, and it has no live view of SCCM, Intune or Defender.
- MCP works with AI tools that can reach the address. A chat website in the cloud cannot reach a server inside your network.
- Code scan reads the list of libraries in a project. It does not read your own code for mistakes, and it cannot tell whether the code uses the weak part of a library.
- A project with no lock file is checked from the versions written in its project file. The installed versions can differ.
- The search for passwords and keys knows the common kinds. It does not find every secret.
- To stop Bworld Secure, close its PowerShell window. If it runs without a window, select **Stop Bworld Secure now** in Settings.

## Help and contributing

- A problem: see [docs/Troubleshooting.md](docs/Troubleshooting.md), then open an issue.
- A security problem: see [SECURITY.md](SECURITY.md). Do not open a public issue.
- A change: see [CONTRIBUTING.md](CONTRIBUTING.md).

Never put real device names, user names, server names or `config.json` in an issue.

## License

[PolyForm Internal Use License 1.0.0](LICENSE), from version 1.23.4.

| You may | You may not |
|---|---|
| Use it inside your own company, free of charge | Distribute it or pass it on to anyone else |
| Change it for your own use | Sell it, or sell a product made from it |
| Read all of the source | Use the name "Bworld Secure" or the logo for another product |

Versions 1.23.3 and older were released under the MIT License and stay under it.

Bworld Secure comes with no warranty. Test it before you rely on it.

Bworld Secure is an independent project. It is not made or endorsed by Microsoft, CISA, NIST or FIRST.
