# How Bworld Secure works

This page is for an admin or a developer who wants to know what happens inside. To install and use the tool, start with the [README](../README.md).

## The two parts

| Part | File | What it does |
|---|---|---|
| The run | `Collect.ps1` | Reads the feeds and your sources, matches them, and writes the results to the `data` folder. |
| The page | `Serve.ps1` | A small web server on `localhost`. It shows the results of the last run and holds the Settings page. |

The page never reads SCCM, Intune or Defender while you browse. It only loads the results file of the last run. This keeps the page fast and keeps the load on your sources to one read per run.

## What starts a run

- **Run now** in Settings.
- The scheduled run, a Windows scheduled task named `Bworld Secure - Collect`. It runs once a day, or every few hours.
- `Collect.ps1` from a PowerShell window.

Reloading the page in the browser does not start a run. It loads the last results again.

Only one run can go at a time. A lock file, `data\collect.lock`, stops a second run. A lock left by a run that crashed is ignored.

## The steps of a run

| Step | What happens | Reads from |
|---|---|---|
| 1 | Download the CISA known exploited list | www.cisa.gov |
| 2 | Download Microsoft security updates: CVE, KB and fixed build per Windows version | api.msrc.microsoft.com |
| 3 | Download NVD product and version data | services.nvd.nist.gov |
| 3b | Download CVE.org product and version data for new CVEs that NVD has not analysed | github.com, release-assets.githubusercontent.com |
| 3c | Download end of support dates for a fixed list of 19 products, once a week | endoflife.date |
| 4 | Read devices, software and missing updates | SCCM (SQL), Intune (Graph), Defender (API) |
| 5 | Join the same device from several sources into one | In memory |
| 6 | Match devices to vulnerabilities | In memory |
| 7 | Add EPSS exploit likelihood scores | epss.empiricalsecurity.com |
| 8 | Read download links and deployment status for the KBs on the page | SCCM (SQL) |
| 9 | Write the results, the history and the data checks | `data` folder |
| 10 | Send the email summary, if it is on | Your mail server |

### Why CVE.org is read as well as NVD

A new CVE first appears on CVE.org, with the product and the versions its publisher names. NVD copies it and later adds its own product data and score. That can take days or weeks. In that time NVD has no product for the CVE, so nothing can be matched.

Step 3b fills this gap. CVE.org publishes one file a day with every record that changed. Bworld Secure reads the days set in **Recent NVD CVEs (days)** and keeps the severities set in **Recent NVD severities**. The score comes from the publisher or from CISA.

- A CVE that NVD has product data for is left alone.
- A CVE in the Microsoft feed is left alone.
- A record is used only when it gives a version to compare.
- Each day is saved in `data\cache`. A later run downloads only the new day.

A source that fails does not stop the run. The run goes on with the other sources and shows the error on the page.

A feed that fails uses its last good copy from `data\cache`.

Two things keep a run short:

- The Microsoft update data is read again only when Microsoft changed it. Otherwise the result of the last run is used (`data\cache\msrc-parsed.json`).
- The results file is written by a small compiled helper. PowerShell compiles it in memory at the start of a run. If the server does not allow that, a slower writer is used and the run log says so.

## How a device is matched

| Kind | Rule |
|---|---|
| Windows | The device build, for example `10.0.26100.7019`, is compared with the fixed build Microsoft lists for each CVE. |
| Apps | The installed app name is matched strictly to an NVD vendor and product. A version inside the vulnerable range is a match. |
| Microsoft updates | Updates that SCCM reports as required are matched to Microsoft CVEs by KB. |
| Defender | Defender findings are added as their own source. |

The last part of the Windows build is the patch level, also called UBR. SCCM reports it in the **OS Build** column (`v_R_System.BuildExt`), which heartbeat discovery fills.

The same device in SCCM, Intune and Defender is joined by Entra device ID, then serial number, then name.

SCCM gives the Entra device ID of hybrid joined and co-managed clients (`v_R_System.AADDeviceID`). Intune and Defender give it for every device. The ID does not change when a computer is renamed or its mainboard is replaced, so it is tried first. **Coverage** shows how many records were joined each way.

## What is stored, and where

Everything stays in the program folder on the server.

| Path | What | Has device data |
|---|---|---|
| `config.json` | Settings. Secrets are encrypted with Windows DPAPI for one account. | No |
| `data\latest.js` | Results of the last run. The page loads this file. | Yes |
| `data\history.json` | Daily totals for the trend line | No |
| `data\age.json` | When each CVE was first found and fixed | No |
| `data\accepted.json` | Accepted risks | Device names, if you accept a risk for a device |
| `data\accepted-log.json` | Every change to the accepted risks | Device names, and the Windows account of the person who made each change |
| `data\fixes.json` | The device count of each fix, and the fixes you follow | The Windows account of the person who followed each fix |
| `data\os-months.json` | The Windows build that each monthly release needed | No |
| `data\cache\` | Last good copy of each public feed | No |
| `data\logs\` | Run logs, last 30 kept | Counts and errors |
| `data\update\` | Backup copies from the last 3 updates | No |
| `data\livescan.json` | The result of the last live check | Yes |
| `data\api-keys.json` | Hashes of the API keys, and the secret for masked names | No |
| `data\api-requests.log` | API and MCP requests | Device names, when someone asks for one device |
| The read-only copy folder, when you turn it on | The page and a copy of `data\latest.js`, for other people | Yes |

On start, Bworld Secure locks its folder to SYSTEM, Administrators and the account that runs it.

The read-only copy is the one place where results are stored outside the program folder. It is off until you set a folder in **Settings > Read-only copy for other people**. The rights on that folder decide who can read it.

## What leaves the server

- Requests to the public feeds. They carry no device data.
- Sign-in and read requests to Microsoft Graph and Defender, when those sources are on.
- The email summary, when you turn it on. It holds counts and CVE numbers.
- Answers of the API, when you switch it on, to the tools that hold a key.
- Nothing else. There is no telemetry and no call home.

An update check contacts GitHub, or your file share, only when you press the button. From GitHub it reads the newest published release, then the exact commit, and installs that commit.

## The page and its server

`Serve.ps1` uses the .NET `HttpListener` class. It listens on `http://localhost:5525/` only.

- It refuses requests from other computers and from other websites.
- A change (save, test, run, update) must be a POST sent by the page itself.
- Every setting is checked on the server before it is saved.
- The page loads no script from the internet.

The full list of protections is in [Security-Review.md](Security-Review.md).

## The live check

`LiveScan.ps1` is started by the page when you select **Check live**. It runs once and ends.

1. It takes the device names from the page and keeps only those that are in the results.
2. For each device, in its own thread: a ping (or port 135), then a WMI connection, then the reads.
3. It compares the answer with each line of the inventory for that device: the Windows build, each missing update, each program with a vulnerability.
4. It gives the device a state. **Fixed**: every compared line has its fix. **Still vulnerable**: a line needs its fix. **Restart needed**: a line needs its fix and a restart is waiting.
5. It writes progress and results to `data\livescan.json`. The **Live check** tab reads that file.

It reads only. The counts on the other tabs do not change.

## Custom checks

`LiveChecks.ps1` is started by the page when you select **Run** on the **Custom checks** tab. It runs once and ends.

1. The page sends the computer names and the ID of a check set. The server makes every check safe: known types only, full paths, plain class and property names.
2. For each device, in its own thread: a ping (or port 135), then a WMI connection, then one read for each check. A check that fails does not stop the next one.
3. A registry check uses `StdRegProv`. A file check uses `CIM_DataFile`. A service check uses `Win32_Service`. An event log check uses `Win32_NTLogEvent`. A WMI check runs one `SELECT`.
4. A text log file check opens the file for reading over the administrator share of the device, and takes the last lines from the last 256 KB.
5. Each answer is compared with the rule of its check: Pass, Fail, or no result.
6. Progress goes to `data\livechecks\run-<set>\run.json`. The full answer of each device goes to its own file in the same folder.

It reads only. The counts on the other tabs do not change.

### The time limit for one device

A WMI call to a device with broken WMI can wait for minutes. The WMI timeout does not always stop it. So the live check and the custom checks have a second, hard limit.

1. Each device runs in its own thread, from a pool. The thread writes its start time and its current step to a shared table.
2. The main loop reads that table. A device that is over the limit is given up: its row is written with the step it was on, and the thread is told to stop.
3. A thread that hangs inside WMI may not stop. The pool then gets one more place, so the other devices keep their speed.
4. When the run is done and a device was given up, the process ends itself. That frees any thread that still hangs.

| Run | Limit for one device |
|---|---|
| WMI health test | 30 seconds. Change it in **Settings > Live check**. |
| Check set | 5 minutes |
| Live check | 4 minutes |

### The WMI health test

**Test WMI on these devices** runs the same `LiveChecks.ps1` with a fixed list of four steps: connect, read `Win32_OperatingSystem`, read one registry value through `StdRegProv`, read the service `Winmgmt`. Each step is timed. An error code gets a plain name and a line with what to try.

A device that is given up goes into `data\livechecks\hung.json`. Later health tests, check sets and live checks leave those devices out. **Ask devices that hung before** on the Custom checks tab, or **Ask them now** on the Live check tab, asks them again. A device that answers leaves the list.

## The API and MCP address

`Api.ps1` is a second, separate listener. `Serve.ps1` starts it when **Settings > API and MCP** is switched on, and stops it when the page stops.

- It reads `data\latest.js`, the alerts and the code scan results. It writes only its own log and key use.
- It listens on `http://127.0.0.1:5529/`, or on `https://+:5529/` when **Answer on the network** is on.
- It answers the same questions two ways: API paths under `/v1/`, and MCP messages on `/mcp`.
- It leaves out stale devices and accepted risks, so its counts match the page.

The guide is in [API.md](API.md).

## The code

| Path | What |
|---|---|
| `Collect.ps1` | The run, from step 1 to step 10 |
| `Serve.ps1` | The web server, the Settings API and the two scheduled tasks |
| `lib\Common.ps1` | Settings, defaults, JSON, secrets, logging and the version number |
| `lib\Feeds.ps1` | CISA, Microsoft, NVD, CVE.org and EPSS downloads |
| `lib\Sccm.ps1` | SQL reads from the site database and the optional CM_SysSupport views |
| `lib\Intune.ps1` | Sign-in and Microsoft Graph reads |
| `lib\Defender.ps1` | Defender for Endpoint reads |
| `lib\Correlate.ps1` | Device joining and matching |
| `lib\Tracking.ps1` | Open-since dates, due dates, accepted risks, data checks and the email summary |
| `lib\Update.ps1` | Update, go back and script signing |
| `lib\Support.ps1` | The cleaned run log for support |
| `lib\Snapshot.ps1` | The read-only copy for other people |
| `lib\Demo.ps1` | The made-up demo devices |
| `Api.ps1` | The API and MCP listener |
| `LiveScan.ps1`, `lib\LiveScan.ps1` | The live check: the question to a device and the comparison with the inventory |
| `LiveChecks.ps1`, `lib\LiveChecks.ps1` | Custom checks: the check sets, the questions to a device and the Pass or Fail rule |
| `lib\Query.ps1`, `lib\ApiTools.ps1`, `lib\ApiAccess.ps1`, `lib\ApiSetup.ps1` | Answers for the API, the list of tools and MCP messages, keys and masked names, and the network setup |
| `web\` | The page: `index.html`, `app.js`, `app.css`, and `detect.js` for the detection scripts |
| `tests\Run-Tests.ps1` | Unit checks for the matching logic |
| `tests\Check-Repo.ps1`, `tests\Invoke-Lint.ps1` | Script syntax, plain ASCII, needed files, and PSScriptAnalyzer |
| `tests\Browser-Tests.py` | Browser tests of every tab, the Settings checks and the read-only copy |
| `.github\` | The automatic checks on GitHub, and the step that publishes a release from a tag |

There are no modules and no build step. Windows PowerShell 5.1 and a browser are enough.

## Demo mode

**Run with demo data** makes up 5,000 devices and matches them to the real feeds. Use it to try the tool, to test a change, or to show the page to someone without real data on the screen.

Demo results use their own tracking file, `data\age-demo.json`, so they never mix with real dates.
