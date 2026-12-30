# Troubleshooting

Start with the run log. It is the newest file in `data\logs\`. Each line has a time, and errors are marked `ERROR` or `WARN`.

## Starting

| What you see | What to do |
|---|---|
| The window closes at once, or says scripts are disabled | Unblock the files: `Get-ChildItem <folder> -Recurse \| Unblock-File`. Start with `Start Bworld Secure.cmd`, not by double-clicking a `.ps1` file. |
| Your servers only run signed scripts | Fill in **Code-signing certificate thumbprint** in **Settings > Updates** and select **Sign scripts now**. |
| The page does not open | Keep the PowerShell window open. Open `http://localhost:5525/` on the server itself. The page does not answer from another computer. |
| The browser asks for a user name and a password | Open `http://localhost:5525/`, not `http://127.0.0.1:5525/`. Edge and Chrome then sign in with your Windows account by themselves. Firefox may still ask: type your Windows name and password. |
| "You do not have access to Bworld Secure" | Your Windows account is not the run account and is in neither group. Ask an administrator of Bworld Secure to add you to the group in **Settings > This page**. Sign out of Windows and in again after you are added. |
| A colleague has no Settings tab, no Plan and no Check live | That person is a viewer. Viewers read, filter and export. Add them to the **Administrators group** if they must change things. |
| Check the groups says Windows does not know the group | Type the group as `DOMAIN\Group name`. For a local group, type only its name. |
| Every account must get in, as before version 1.30.0 | Untick **Ask Windows who opens the page** in **Settings > This page**. |
| The port is in use | Another program has port 5525. Close the other program, or change the port in **Settings > This page**. |
| Secrets are empty after you sign in as another account | Secrets are encrypted for the account that saved them. Sign in as the run account and enter them again. |

## The page shows old or no data

| What you see | What to do |
|---|---|
| "Data from" shows an old date | Reloading the page does not read new data. Select **Run now** in Settings, or turn on the scheduled run. |
| The first page asks you to open Settings | No run has finished yet. Fill in Settings and select **Run now**, or select **Run with demo data**. |
| Run now says "A collection is already running" | Wait for it to finish. The Settings page shows the step it is on. |
| The scheduled run did not happen | Open Task Scheduler and look at `Bworld Secure - Collect`. To run while signed out, turn the scheduled run on again and enter your Windows password. |
| The page is gone after a restart of the server | Turn on **Settings > Run without a window**, with your Windows password, so it starts with the server. |
| You do not know if Bworld Secure is running | Double-click `Start Bworld Secure.cmd`. If it already runs, it only opens the browser. |

## Feeds

| What you see | What to do |
|---|---|
| Test internet feeds fails | Ask the firewall team for the hosts in [Permission-Request.md](Permission-Request.md). Enter a proxy in **Settings > General** if the server uses one. |
| A CVE that other tools show is missing | Check **Settings > General > Use CVE.org product data for new CVEs** is on, then select **Test internet feeds**. The GitHub line must say OK. Also check the CVE is inside **Recent NVD CVEs (days)** and **Recent NVD severities**. A CVE whose record gives no version to compare is not on the **Vulnerabilities** tab. Look on the **Possible** tab. |
| The page says CVE.org was not read | The server cannot reach `github.com` or `release-assets.githubusercontent.com`. Ask for both in the proxy allow list, or switch the setting off. The rest of the run is not affected. |
| The run log says endoflife.date was not read | The server cannot reach `endoflife.date`. The End of support card still works, from the saved copy or from the list that came with this version. Ask for the host in the proxy allow list to keep the dates current, or switch **Read end of support dates** off. |
| End of support shows the Home and Pro date for Enterprise devices | The inventory did not give the edition. This happens for a device that is only in Intune. The row names the Enterprise and Education date too. A device that SCCM also knows gets its own edition. |
| Months behind shows "3 or more" | The count goes back as far as Bworld Secure has data. Raise **Microsoft months to read** in **Settings > General** for a longer count now, or wait: it grows by one month with every month. |
| NVD is slow | Get a free NVD API key and enter it in **Settings > General**. Without a key, NVD takes a few minutes. |
| A run is slow, and you do not know why | Open **Settings > Run > Time per step in the last run**. The slowest step is in bold. The run log ends with the same list. |
| "The download from ... is larger than ... MB. It was stopped." | A download was far larger than that source ever sends. The run goes on without it. If it happens on every run, send the cleaned run log. |
| A feed failed in the log, but the run finished | The run used the last good copy from `data\cache`. The next run tries again. |

## SCCM

| What you see | What to do |
|---|---|
| "The SQL server's certificate is not trusted by this server" | Ask the DBA for a trusted certificate. Tick **Trust the SQL server certificate** only if the DBA agrees. |
| Login failed, or SELECT permission denied | The run account needs read access to the site database. The grants are in [Permission-Request.md](Permission-Request.md). |
| "Patch level not reported" on many devices | The patch level comes from the **OS Build** column in the console (`v_R_System.BuildExt`). Heartbeat discovery fills it. Check that heartbeat discovery is on, and that you run version 1.5.1 or newer. |
| No installed software | Check that hardware inventory is on and collects installed programs. |
| "The CM_SysSupport views in ... could not be read" | Check the database name in **Settings > SCCM**. The run account needs read access to that database. Leave the field empty if you do not have these views. |
| Owner shows, but department and manager are empty | The user view failed, and the fallback found no data for that user. The run log says which view was used. |

## Intune and Defender

| What you see | What to do |
|---|---|
| "Certificate ... was not found" | Install the certificate in the personal store of the run account or of the computer. |
| "The certificate has no usable private key for this account" | Give the run account read access to the private key, or import the certificate again with its key. |
| Sign-in works, but a read is refused (403) | An API permission is missing, or admin consent was not granted. The list is in [Permission-Request.md](Permission-Request.md). |
| "The Intune export job did not finish within 20 minutes" | Run again later. Intune builds the app report on its side, and it is sometimes slow. |
| A test fails with a code that starts with AADSTS | Read the line "What to do" under the message. The **Help** tab has the full table, and says who can fix each one. |
| **Find certificates on this server** shows nothing | No certificate with a private key is in the Personal store of the computer or of your account. The **Help** tab shows both ways to get one. |
| "Could not read Intune update rings" | The app registration needs DeviceManagementConfiguration.Read.All with admin consent. Or untick **Read update rings** in **Settings > Intune**. |
| Wrong sign-in host for a government tenant | Pick the right **Cloud** under **Settings > Azure app**. |

## Results look wrong

The run log has a line "devices are in more than one source". It shows how many records were joined by Entra device ID, by serial number and by computer name. **Coverage** shows the same numbers. A high count by computer name means the sources share few IDs and serial numbers. Check a few such devices in the Devices tab.

The run log also has a line "SCCM: ... clients have an Entra device ID". When it says 0, SCCM does not know the IDs. Check that the clients are hybrid joined or co-managed, and that heartbeat discovery is on.

| What you see | What to do |
|---|---|
| An app you know is vulnerable is not listed | Its installed name differs from the NVD product name. Find it under **Apps with no match** on the Products tab. Then add a line in **Settings > General > App name fixes**, for example `Acme PDF Studio => acme:pdf_studio`. |
| The run log says "slow writer" | The server does not allow PowerShell to compile the fast writer. The run still works. It takes longer. |
| Too few app matches | Open the **Possible** tab. It lists the CVEs that name your software, where no version could be compared. Tick **Include possible matches** at the top of the page to add them to every count. |
| Support asks for numbers from your server | Open **Settings > Run log for support**. Select **Show cleaned run log**. Then select **Report on GitHub** to open an issue with the numbers filled in, or **Download** to send the file another way. The lines that start with `Status:` hold the numbers. |
| The Possible tab is long | Work from the top: it is ordered by priority. Use **Known exploited only** first. A CVE you checked and that does not affect you: open it and select **Accept the risk for this CVE**. |
| A CVE is on the Possible tab and on a device as vulnerable | Both are right. Some devices have a version in the vulnerable range. Other devices have the software, but with no version to compare. |
| Too many old devices | Devices not seen for 30 days are hidden by default. Change the number in **Settings > General**. |
| The same computer shows twice | The sources report different names and serial numbers for it. Check the device in each source. |
| A fixed CVE is still listed | The page shows the last run. Run again after the devices report their new state to SCCM, Intune or Defender. |
| A yellow box at the top of the page | A data check found something odd, for example a source with no devices. The box says which. |

## No download links from SCCM

The **Get the fix** box still works without them. It shows the Microsoft Update Catalog link.

| Line in the run log | Meaning |
|---|---|
| "none of the (n) KBs is in the SCCM update catalog" | SCCM does not sync these products or classifications. |
| "0 file records", followed by "detail" lines | SCCM has the updates but the file names were not found. Send the cleaned run log. The detail lines hold counts and SCCM object names only. |
| "(n) file records ... 0 with a web address" | The files have no Microsoft download address in SCCM. |

## Slow runs

Open **Settings > Run log for support** and select **Show cleaned run log**. The table at the top lists the time of each step.

| Slow step | What to do |
|---|---|
| "Intune: requesting app inventory export" | Microsoft builds this report on its side. It often takes one to three minutes. Nothing on the server makes it faster. |
| "Intune: slow reader" appears in the log | The server does not allow the compiled reader. The run still works. Ask whether Constrained Language Mode is on for the run account. |
| "SCCM: reading which devices still need those updates" | The SCCM database is busy or large. Run outside the hours of SCCM summarization, or ask the DBA to check the load at that time. |
| "SCCM: reading ..." for one detail | That view is slow on your site. Send the cleaned run log. |

## Updates

| What you see | What to do |
|---|---|
| "GitHub did not find ..." | Check the repository name in **Get updates from**. A private copy of the repository needs a GitHub token. |
| GitHub is blocked on the server | Download the zip on another computer. Put it on a file share, and enter that path in **Get updates from**. |
| The update stopped with a script error | Nothing was changed. The new files had an error. Try again later or report it. |
| The new version has a problem | Select **Go back to (version)** in **Settings > Updates**. |
| "No published release was found" | The repository has no release yet, so the newest code on the branch was used. This is normal for your own copy of the repository. |
| You need a fix that is not in a release yet | Set **Install from GitHub** to **The newest code on the branch**. Set it back after the update. |

## Read-only copy

| What you see | What to do |
|---|---|
| "(account) cannot write to (folder)" | Give that account Modify rights on the folder and on the share. A scheduled run uses the account of the scheduled task. |
| "(folder) already has other files in it" | Use an empty folder. Bworld Secure does not write into a folder with other files. |
| "The results are demo data" | Run with your real sources first. Demo results are never copied. |
| The copy shows old results | Open **Settings > Read-only copy for other people**. The line under the button shows the last write and its error. |
| A browser shows a blank page from the share | Open `Bworld Secure.html`, not a file inside `web`. Some browsers block scripts on a share that is not in the intranet zone. Ask for the share to be added to the intranet zone. |

## Live check

| What you see | What to do |
|---|---|
| No **Check live** result, and "switched off" | Tick **Switch on the live check** in **Settings > Live check**, and save. |
| "Offline" | The device did not answer a ping or on port 135. It is off, or not on a network that the server can reach. |
| "Not in DNS" | The name in the inventory does not resolve. The device may be renamed or removed. |
| "No access" | The account that runs Bworld Secure is not an administrator of that device. |
| "WMI blocked" | The device is online, but a firewall blocks WMI. Allow "Windows Management Instrumentation" inbound from the server. |
| A program shows "Could not compare" | It is not in the installed programs list of the device. It may be removed, or installed for one user only. |
| An update shows "Not in the installed updates list" | A newer update may have replaced it. Look at the Windows build line. |
| "WMI hangs" | The device gave no answer in 4 minutes. Later checks leave it out. Test it with **Test WMI on these devices** on the **Custom checks** tab. |
| "Not asked" | WMI hung on this device in an earlier run. Select **Ask them now** above the list to check those devices again. |
| "This list has more devices than one check takes" | Filter the list further, or raise the limit in **Settings > Live check**. |
| The check stops early | Open the newest `live-*.log` in `data\logs`. |

## Custom checks

| What you see | What to do |
|---|---|
| The tab shows only steps | Tick **Switch on the live check** in **Settings > Live check**, and save. |
| "Offline", "Not in DNS", "No access", "WMI blocked" | The same as for the live check, above. |
| "WMI hangs" | The device did not answer a step within the time limit. On the device, restart the service "Windows Management Instrumentation". If it hangs again, run `winmgmt /verifyrepository` on the device. |
| "Not asked" | WMI hung on this device in an earlier run, so the run left it out. Tick **Ask devices that hung before** and run again, or select **Clear this list**. |
| "WMI problem" | Select the row. It names the step, the error and what to try. **Export the fix list** gives the same for every device. |
| "RPC unavailable" on a device that answers a ping | A firewall blocks port 135 or the dynamic RPC ports. Allow "Windows Management Instrumentation" inbound from the server. |
| "Class missing", "Provider failed to load" or "Namespace missing" | The WMI repository of the device is damaged. On the device, run `winmgmt /verifyrepository`. If it is not consistent, run `winmgmt /salvagerepository`. |
| Healthy devices show as "WMI hangs" | The network is slow. Raise **WMI health test: longest wait for one device** in **Settings > Live check**. |
| "Could not read" in one column | Select the row. The full answer gives the reason for that check. |
| "Invalid class" or "Invalid namespace" | The WMI class or namespace is not on that device. Check the spelling. |
| "Invalid query" | The WMI filter is wrong. Use the form `DeviceID='C:'`. |
| "Access refused to the share" on a log file | The account is not an administrator of the device, or the administrator shares are off. |
| "The file could not be opened over the share" | A firewall blocks port 445 from the server to the device. |
| An event log check takes minutes | The log is large. Use fewer days, or add a source or an event ID. |
| An event log check finds nothing in a log under Applications and Services | Those logs cannot be read this way. Use System, Application or Security. |
| "A file check needs a full path" | Use a path such as `C:\Windows\notepad.exe`. `%windir%` does not work. A `*` works in one place only: `C:\Users\*\` stands for every user profile. |
| "None of these devices is in the results" | Tick **Allow computers that are not in the results** in **Settings > Live check**. |
| The run stops early | Open the newest `checks-*.log` in `data\logs`. |

## API and MCP

| What you see | What to do |
|---|---|
| The **API** tab says "Off" | Tick **Switch on the API and MCP address** in **Settings > API and MCP**, and save. |
| "Switched on, but not running" | Read the message on the tab. The port is in use, or the network setup was not run. Pick another port, or select **Set up the network address**. |
| 401 from a tool | The key is wrong or removed. The header must read `Authorization: Bearer`, a space, then the key. |
| 403 from a tool | The key may not read that area, or the address is not in **Allowed addresses**. |
| A certificate warning on another computer | Download the certificate on the **API** tab and add it to the trusted root certificates of that computer. Or use a certificate from your own certificate authority. |
| Another computer gets no answer | Tick **Answer on the network**, save, and run the setup. Then check the firewalls between the two computers. |
| The AI assistant shows names such as device-1a2b3c4d5e | The key masks names. Paste the name under **Find the real name** on the **API** tab. |
| The numbers differ from another tool | The API answers from the last run. Look at `dataFrom` in the answer. |

More in [API.md](API.md).

## Detection scripts

| What you see | What to do |
|---|---|
| Status "No connection" | WinRM and WMI both failed. Check the firewall, and that your account is an administrator of that computer. |
| Status "Check" | The script cannot decide, for example when NVD gives no version range. The Details column says why. |
| The script misses a new fix | The rules come from the last run. Download the script again after a new run. |

## Still stuck

1. Open **Settings > Run log for support**.
2. Select **Show cleaned run log**. Names, accounts, IDs and addresses are replaced by labels.
3. Read the text, then select **Copy**.
4. Open an issue with the version, what you did and the cleaned log.

Never paste `config.json`.
