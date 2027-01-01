# Changelog

Settings > Updates shows the notes for every version newer than the one you run.

## 1.40.4

- **The demo rows on Possible stay.** The demo used OpenVPN, and its rows came from CVE records of the last 30 days, so they could drop out. The demo now uses VMware Workstation, which has CVEs on the known exploited list.

## 1.40.3

- **Demo data has possible matches.** A few demo devices have Node.js, TeamViewer or OpenVPN with no version in the inventory, so the **Possible** tab shows rows when you try the tool with demo data. The other demo numbers do not change.
- The guide has pictures of Possible, Live check, Products and API.

## 1.40.2

- **Help** lists more goals under **More things to do**: classic Teams leftovers, watched devices, the SIEM, Possible, apps with no match, the code scan, the AI company and model, the API and This computer. A viewer gets Possible and Code.
- The guide has pictures of Fix first, End of support, Alerts, Code, Coverage, Help, Settings and the two roles.

## 1.40.1

- **Help** has a table of the menu groups: what each group is for, with a link to each of its tabs. A viewer sees only the groups a viewer has.

## 1.40.0

- **The menu has five groups.** The 15 tabs are sorted by job, with the group name above each set: **Find** (Vulnerabilities, Possible, Alerts, Code), **Fix** (Fix first, Report), **Inventory** (Devices, Products, Groups, Coverage), **Ask devices** (Live check, Custom checks) and **Setup** (Settings, API, Help). Every tab is still one click away. The group of the open tab is colored.
- The menu has its own row under the name of the tool. The top of the page is lower than before on most screens.
- New pictures of the main pages in the README.

## 1.39.1

- **Pictures** of the check set **Classic Teams leftovers** in the README.
- Demo data: a file that must not exist is now missing on most demo devices, so a demo run of the set shows Pass and Fail.

## 1.39.0

- **A check set that finds classic Teams leftovers.** **Custom checks** has a new set, **Classic Teams leftovers**. It looks for classic Teams in every user profile of a device, and for Teams Machine-Wide Installer. Each device gets Pass or Fail. Open a row to see the profiles.
- **A file check can ask every user profile.** Type `C:\Users\*\` at the start of the path. The answer says in how many profiles the file or folder is.
- An install that has its own check sets gets the new set once. Delete it if you do not need it.

## 1.38.0

- **Retired products say Remove, not Update.** Classic Microsoft Teams, Adobe Flash Player, Adobe Shockwave Player, Microsoft Silverlight, QuickTime for Windows and Skype have no newer version. **Fix first**, the vulnerability page, the device panel, the report, the AI plan and the API now name the action **Remove**.
- **Steps for classic Teams.** **Get the fix** says where classic Teams stays on a device: Teams Machine-Wide Installer, and one copy in each user profile. It gives the two commands to copy, and how to run them with SCCM, Intune or another tool.
- Bworld Secure still removes nothing by itself. A person runs each command.

## 1.37.2

- **Fixed: Show the models gave one long entry.** In **Settings > AI help**, the list held every model name in one entry, with commas. Each model is now its own entry.
- **Pictures** of the AI company list and the model list in the README.

## 1.37.1

- **Show the models.** **Settings > AI help** has a new button. It asks the AI address for its list of models, the newest first when the company gives dates. Pick one to fill in the model name.
- The request holds the key and nothing of a run. It works before AI help is switched on.

## 1.37.0

- **Pick your AI company in Settings.** **Settings > AI help** has a new list, **AI company**. It fills in the address for Ollama, LM Studio, Anthropic, OpenAI, Azure OpenAI, Google Gemini, DeepSeek, xAI Grok, Mistral, Cohere, Perplexity, Groq, Cerebras, Together AI, Fireworks AI and OpenRouter.
- You still type the model name and the key. Any other OpenAI-type address still works.
- The README lists the companies and their addresses, and what goes to the AI model.

## 1.36.2

- **Patch status is now named OS patch status**, in the device lists, the device panel and the CSV files. It covers the operating system only.
- **A CVE page says when devices show Up to date but are listed for other software.** The note names the **Found as** column, which shows the software that needs its own update.

## 1.36.1

- **The Live check now uses the list of devices that hung.** A device where WMI hung in an earlier run is not asked. It shows as **Not asked**, and counts under **No answer**.
- A device that gives no answer in 4 minutes during a Live check shows as **WMI hangs**, and goes on the list.
- The Live check tab says how many devices were left out. Select **Ask them now** to check only those. A device that answers leaves the list.
- It is one list for the Live check, the check sets and the WMI health test. Clear it on the **Custom checks** tab.

## 1.36.0

- **WMI health test (new).** On the **Custom checks** tab, select **Test WMI on these devices**. It finds the devices where WMI is broken or hangs, before they slow down a real run.
- The test does four small reads on each device, and times each one: connect to WMI, read the Windows name, read one registry value, read one service. The table shows which step failed.
- A device gets one of three answers: **Healthy**, **WMI problem** or **WMI hangs**. Select **Use the healthy devices**, and run a check set on those.
- **A hung device no longer holds up a run.** Each device has a hard time limit. When a device does not answer in time, the run gives it up and asks the next one. In the health test the limit is 30 seconds. Change it in **Settings > Live check > WMI health test: longest wait for one device**.
- The same hard limit now guards check sets (5 minutes for one device) and the Live check (4 minutes for one device).
- **Devices that hung are left out next time.** Bworld Secure keeps a list of them. A later health test or check set does not ask them, and shows them as **Not asked**. Tick **Ask devices that hung before** to try them again. A device that answers as healthy leaves the list. **Clear this list** empties it.
- **WMI errors have a plain name.** For example `0x800706BA` shows as "RPC unavailable", and `0x80041013` as "Provider failed to load". Each one comes with what to try.
- **Export the fix list** gives a CSV of the devices with a WMI problem: the failed step, the error code and what to try. Hand it to the person who repairs them.
- Not tested yet against a device where WMI really hangs. The hard limit was tested with a made-up device that never answers. All real runs were against the computer that Bworld Secure runs on.

## 1.35.1

- Custom checks: the box for the computer names now uses the full width of the card.
- The README and the website have pictures of the Custom checks tab.

## 1.35.0

- **Custom checks (new).** A new tab, for administrators. Ask a list of devices your own questions, directly from the server. It needs **Settings > Live check > Switch on the live check**.
- A check reads one thing: a registry value or key, a file or folder, a service, a WMI class, the event log, or the last lines of a text log file.
- A check can have a rule, such as "must be equal to Running" or "must be at least 10.0.19045". The table then shows **Pass** or **Fail** for each device.
- Save your checks as a **check set** and run the set again later. Two example sets come with it: **Patch health** and **SCCM client**. Change them or delete them.
- **Only test which devices answer** asks no question. It shows which devices are on, which are off, and which refuse the server. Then select **Use the devices that answered** and run a set on those.
- Type or paste the computer names, or select **Custom checks** on the Devices list or on a vulnerability.
- The last run of each set is kept. Select a row for the full answer: every event, every log line, every WMI row. Two CSV exports: one row for each device, or one row for each line.
- A check runs nothing on a device and changes nothing. A text log file is read over the administrator share of the device, so that check also needs port 445.
- New setting **Allow computers that are not in the results**, on by default. Switch it off to ask only devices that SCCM, Intune or Defender reported.
- Not tested yet against devices on a real network. The checks were run against the computer that Bworld Secure runs on.

## 1.34.0

- **End of support (new).** Fix first has a card **End of support**. It lists the Windows versions and the software on your devices that get no security updates any more, and those that lose them in the next 6, 12 or 24 months. Each row has the date, the time left and the devices.
- It checks Windows, Windows Server, SQL Server, Office, .NET, Java, Exchange, SharePoint, Visual Studio, PowerShell, Python, Node.js, PHP, Tomcat, PostgreSQL, MySQL, MongoDB and Citrix VDA.
- Windows Enterprise and Education get a later date than Home and Pro, and LTSC a later one again. Bworld Secure reads the edition from the inventory. Where the inventory does not give it, the row shows the Home and Pro date and names the later date.
- A device panel shows the end of support of its Windows version and its software. The device export has it too.
- The dates come from endoflife.date, a public list. Bworld Secure downloads a fixed list of products once a week. It sends nothing about your devices. If the server cannot reach the site, it uses its saved copy, or the list that comes with this version. Switch it off in **Settings > General > Read end of support dates**.
- **Months behind (new).** The Groups tab has a card **Months behind**: your Windows devices by the number of monthly updates they miss. Select a line for its devices.
- The groups table has three new columns: **2 or more months behind**, **Average months behind** and **Windows out of support**. Sort on them to see which department, site or update ring falls behind.
- The count now goes back further than **Microsoft months to read**. Bworld Secure keeps the build of each month in `data\os-months.json`, so the count grows by one month with every month it runs, up to three years. A device behind every month it knows shows as "3 or more".
- Device tables have a column **Months behind**. It is off at first. Turn it on with **Columns**.
- The email summary has a line for the product versions that lose support in the next 90 days.

## 1.33.0

- **Why a device does not take an update (new).** Open a device. The box **What can stop an update here** says if a restart is waiting, if C: is low on space, if the update scan fails, or if the device has not scanned for 14 days.
- **Fix first counts these devices.** "Devices that cannot get a fix now" has three new lines: low disk space, the update scan fails, and no update scan for 14 days or more. **Waiting for a restart** now also counts the devices where Windows itself reports a waiting restart.
- **Install errors have their code.** The fix box of a KB lists the most common install errors with what they mean, for example `0x80070070 (not enough disk space)`. A device panel shows the error of that device.
- For this, Bworld Secure reads three more SCCM views: `v_UpdateScanStatus`, `v_CombinedDeviceResources` and `v_GS_LOGICAL_DISK`. Each one is read alone. If one cannot be read, that part is left out and the run log says so.
- **Settings > SCCM > Test SCCM connection** now says if these views, and the view for replaced updates, can be read.
- From Intune, Bworld Secure reads the free disk space of Windows devices. It needs no new permission.

## 1.32.0

- **Follow a fix (new).** On Fix first, open a fix and select **Follow this fix**. Bworld Secure keeps its device count at every run. The new card **Fixes you follow** shows the count at the start, the count now, the share that is fixed and a line with one point per run. A fix on no device is marked Done.
- **Due soon (new).** Fix first lists the fixes whose vulnerabilities reach their due date in the next 7, 14 or 30 days, soonest first. **List the vulnerabilities** opens them on the Vulnerabilities tab.
- **The email summary has a line for what is due in the next 7 days.**
- **New from Microsoft (new).** Fix first shows what a monthly Microsoft release means for your devices: the vulnerabilities that are on them, how many are known exploited or critical, and the devices per fix. Pick the release month. **Export CSV** gives the table for a change request.
- **Replaced updates in SCCM (new).** When a newer update replaces an older one, SCCM can keep the old one as required and its deployment as failed, on devices that have the newer one. The fix box now names the update that replaces it and counts those devices. Fix first has the line **An old update still shows as required**. These devices are no longer counted under **Update install failed**.
- For the replaced updates, Bworld Secure reads one more SCCM view: `v_CIRelation`. Without that permission the run still finishes, and the log says that the replaced updates were not read. The new grant is in [docs/Permission-Request.md](docs/Permission-Request.md).
- Viewers see the followed fixes, Due soon and New from Microsoft. Only an administrator follows a fix or stops following it.
- New data file: `data\fixes.json`.

## 1.31.0

- **Why this device is listed (new).** Open a device. Each fix now shows the record behind it: the name and version as the inventory gives them, the publisher, which inventory reported it, and what the name was matched to.
- **The device list of a CVE has a "Found as" column.** It shows the software and version found on each device. The CSV export has it too, with "Reported by" and "Matched to".
- **Change the end date of an accepted risk (new).** Select **Change the end date** on the CVE, the device or in Settings > Accepted risks. You no longer remove it and add it again. The reason and the first person stay.
- **Every change to an accepted risk is kept.** Added, end date changed, removed: with the day, the person and the old date.
- **An accepted risk records the person who asked.** Before, it recorded the account that runs Bworld Secure.
- **Evidence for one month (new).** Report > Evidence for one month. One document: the runs, what was first found, what was fixed and how many days it took, what was late, and every change to the accepted risks.
- **Evidence for one CVE (new).** On a CVE page, select **Evidence (HTML)**. One document: the CVE, its dates, the fix, the accepted risk, and each device with the record that put it on the list.
- The evidence documents carry your logo and colors. Viewers can download them.
- Bworld Secure now keeps the severity and title of each CVE it has seen, so a fixed CVE still has them in the evidence. CVEs fixed before this version show the ID and the dates only.

## 1.30.1

- **Help tab: how to use the page (new).** Seven steps from the scan to the fix, each with a link to the tab. Below it, a list of common goals and where to go for each.
- **Help tab: who can open this page (new).** Your account and your role, the two roles, what each role sees, and the steps to let colleagues in.
- **A viewer gets a help page of their own.** It lists what a viewer can do. The setup of Intune and Defender is left out for a viewer.

## 1.30.0

- **The page asks Windows who you are (new):** the browser signs in with your Windows account. There is no new password. Edge and Chrome show no password box at `http://localhost`.
- **Two roles (new), in Settings > This page:**
  - **Administrators:** the account that runs Bworld Secure, and the members of the **Administrators group**. They do everything.
  - **Viewers:** the members of the **Viewers group**. They read, filter and export the lists and the report. They have no Settings, no Run now, no accepted risks, no Live check, no API tab and no AI help.
- **Everyone else is refused.** Until now every account on the server could open the page, change the settings and use a saved AI key.
- **After this update** only the account that runs Bworld Secure gets in, until you fill in a group. **Check the groups** asks Windows if it knows the names.
- **Who did it:** the log records who saved the settings and who asked the AI model for a plan or a runbook.
- The page shows your account and your role at the top right.
- Open the page as `http://localhost:5525`. At `http://127.0.0.1:5525` the browser asks for your Windows name and password.
- To go back to the old way, untick **Ask Windows who opens the page**.

## 1.29.0

- **Settings cards open and close (new):** select a card title to open or close that card. The page is now a short list of titles.
- **On the first visit** only **Data collection** is open. After that the browser remembers which cards you left open.
- **Open all** and **Close all** are at the top of the page.
- **On and Off in the title:** a card with a switch shows **On** or **Off** next to its title, so you see what is in use without opening the card.
- A closed card keeps its values. **Save settings** still saves every card.

## 1.28.0

- **The plan as slides (new):** **Download the slides** saves the plan as a PowerPoint file for the managers who approve the change. Find it next to **Download the plan**, on a Fix first action and on a vulnerability page.
- **Six slides:** the cover, the summary with the numbers of the scan, why it matters, what will be done, what to expect, and the approval. More than six steps go on a second steps slide.
- **Your brand:** the slides use the logo, the colors and the font of **Settings > Management report**.
- **Yours to edit:** every text is a normal text box. Open the file in PowerPoint and change what you like.
- The file is made in the browser. Nothing is sent anywhere, and the AI model is not asked again.

## 1.27.0

- **Your brand on every document (new):** the management report, the plan and the runbook now carry your logo, your colors and your font. Set them in **Settings > Management report**.
- **Three ways to fill it in:**
  - **Take the colors from the logo:** upload a PNG or JPEG. The page reads the two main colors from the picture. Nothing is sent anywhere.
  - **Read the colors from the website:** fill in the company website. Bworld Secure reads the home page and its style sheets once, and picks the two most used brand colors.
  - **Read the brand guide with the AI model:** paste the text of the brand guide. The AI model of **Settings > AI help** fills in the colors, the font and how the organization writes.
- **Nothing is saved until you select Save settings.** Check the values first. You can also type every value by hand.
- **Plan and runbook as documents:** **Download the plan** and **Download the runbook** now save an HTML document with your brand. The plan has lines for the approval signatures. The runbook has check boxes. **Copy** still gives plain text.
- **Voice:** fill in **How the organization writes**, such as "plain, direct, no hype". The AI model writes new plans and runbooks that way.
- **Email summary:** the top line takes the main color.
- With no brand set, everything looks as before.

## 1.26.0

- **Plan and runbook now start from the run.** First the run finds what is wrong. Then you pick what to repair. The AI model writes for those findings: the installed versions, the number of devices, servers or workstations, and which source lists them.
- **Fix first:** every action now has **Write a plan**. One plan covers the whole action, such as "Update Google Chrome" on 40 devices for 12 vulnerabilities. A vulnerability page keeps its own plan.
- **Plan, for approval:** the plan is now written for the managers who approve a change. It says what the run found, why it matters, what will be done, what people will notice, what can go wrong, how it is undone, and when it worked. **Copy the plan** or **Download the plan** for a change request.
- **Runbook, for the technicians:** the how-to for the approved plan. With one device it leaves out "Test on one device".
- **Out of date:** a plan belongs to its findings. When a later run finds other versions or other kinds of devices, the page says so and asks for a new plan.
- **What is sent changed:** the device counts and installed versions now go to the AI model, because the plan is written for them. Device names, user names and serial numbers are still never sent. With a local model, nothing leaves your network.
- Plans from 1.24 and 1.25 show as out of date. Select **Write the plan again**.

## 1.25.0

- **This computer (new source, off by default):** Bworld Secure can now check the computer it runs on. Turn on **Settings > This computer > Read this computer**. It reads the Windows build and the installed programs, and it can ask Windows Update which updates are missing. It needs no SCCM, Intune or Defender.
- **Use it for:** one PC at home or in a small office, a server that no tool manages, or a first try with real data.
- **It reads only:** the Windows Update search installs nothing. The missing updates are listed in the run log.
- **AI help:** with this computer as the only source, the runbook describes a manual install.

## 1.24.0

- **AI help (new, off by default):** a vulnerability page can now get a **Plan** and then a **Runbook**, written by an AI model you choose in **Settings > AI help**. The plan is the short answer. The runbook is the complete how-to in five parts, and every step has a result you can check.
- **Your choice of model:** a local model (Ollama, LM Studio or any OpenAI-type address) or Claude. With a local model, nothing leaves your network.
- **What is sent:** public facts of the CVE only. No device name, user name or device count.
- **What the AI does not do:** it does not decide what is vulnerable, and it changes nothing. Counts and "fixed" still come from the run.
- **Runbook:** copy it or download it for a change request.

## 1.23.4

- **License:** from this version, Bworld Secure is under the PolyForm Internal Use License 1.0.0. You may use and change it inside your own company, free of charge. You may not distribute it or sell it. Versions 1.23.3 and older stay under the MIT License.
- **Website:** the tool now has a page on security.bworldtools.com.

## 1.23.3

- **Possible:** when NVD names a product with no version and CVE.org gives one, the CVE.org version is now compared with the installed version. The device then shows as vulnerable or is left out, and no longer as a possible match.
- **Run log:** the feeds status line counts the CVEs that got a version this way.

## 1.23.2

- **Possible:** CVEs for the old Edge (the one that was part of Windows 10) no longer show as a possible match for the Edge that is installed today. NVD gives these records no version, so every device with Edge was listed.
- **Report on GitHub:** the issue text now holds the slowest steps and the total run time. Before, a long list of short steps pushed them out of the text. The possible matches are cut to the eight largest products, and the run log keeps them all.

## 1.23.1
- **Status lines in the run log.** Every run now ends with lines that start with `Status:`. They hold the numbers that support asks for, so you do not have to look them up on the page.
- The lines give: devices per source and how many have an Entra device ID, how records were joined, app names with and without a match, the feed counts, and the possible matches per product.
- The lines hold counts and public product names only. No device, user or server name.
- Send them with **Settings > Run log for support > Show cleaned run log**, then **Download**.
- **Report on GitHub.** A new button next to Download opens a new GitHub issue in your browser, with the Status lines, the warnings and the time per step filled in. Add your question and select Create.
- The server sends nothing to GitHub. Your browser opens the page, you read the text, and you decide. The issue is public, so the text holds counts and public product names only.

## 1.23.0
- **New Possible tab.** It lists the CVEs that name software on your devices, where no version could be compared. Before, a new CVE with no version in its record was left out without a word.
- A possible match is never counted as vulnerable. It stays out of the counts, the Fix first list, the report and the alerts.
- Each row shows the software, the version on your devices, the number of devices to check, and why it is not confirmed: no version in the CVE record, or no version in the inventory.
- The tab says what to do: read the vendor advisory, compare the version, then update the software or accept the risk with a reason. An accepted CVE leaves the list until the end date.
- A CVE with only possible matches opens with a note that it is not confirmed, and lists the devices to check. A CVE with confirmed and possible devices says how many more devices have a possible match.
- **CVE.org records with no version are now read.** A record that calls a product affected, but gives no version or only source code commits, now gives a possible match. Microsoft products are left to the Microsoft feed.
- The first run after this update reads the CVE.org daily files again. That run takes a few minutes longer.
- The **Vulnerabilities** list links to the possible matches and shows how many there are.
- **API and MCP:** the new `possible_matches` tool, at `/v1/possible`, gives the same list. Each answer says it is not confirmed.
- **Live check** no longer compares software that has only a possible match. It could not call such a device fixed or still vulnerable.

## 1.22.0
- **New Help tab: set up Intune and Defender.** It takes you through the app registration in five steps: choose what to read, send the request, get the certificate in place, fill in Settings, test.
- Tick what Bworld Secure should read. The page lists the exact permissions for those choices, and nothing more.
- **A request for the security team, ready to send.** The text follows your choices: the permissions, the certificate or the client secret, the values to send back, and the internet addresses for your cloud. Copy it or download it.
- Certificate steps for both ways: you make it on the server with one command, or the security team issues it from the company certificate authority. The page lists what the certificate must have.
- A table shows where each value in **Settings > Azure app** comes from and what it looks like. It also shows which values are still empty.
- **Settings > Azure app > Find certificates on this server** lists the certificates that can be used, with their expiry date. Select **Use** to fill in the thumbprint. It only reads the list. It opens no private key.
- **A failed test now says what to do.** Test Intune connection and Test Defender connection add a plain line under the Microsoft error: a wrong ID, a certificate that is not uploaded, a Secret ID in place of the secret, a missing permission, a private key that cannot be read, or a blocked network.

## 1.21.0
- **One device, one record.** SCCM now also gives the Entra device ID of each client. A device in SCCM and in Intune is joined by that ID first. Before, SCCM gave no ID, so such devices were joined by serial number or by name only.
- The ID comes from `v_R_System.AADDeviceID`, a view that Bworld Secure already reads. No new permission is needed. An SCCM version without that column still works: serial number and name are used.
- **Coverage** shows how many devices are in more than one source, and how their records were joined: by Entra device ID, by serial number or by computer name.
- **Time per step.** The run log ends with the seconds each step took. **Settings > Run** shows the same as a table, with the slowest step in bold. Send it when a run is slow.
- **Fix first** has a new **Order** choice: known exploited first, most vulnerabilities closed, or most devices. A new column shows how many vulnerabilities each action closes.
- **Size limits on downloads.** Every download now stops at a limit, so a wrong or tampered file cannot fill the disk or the memory. A CVE.org record over 8 MB is skipped.
- An update zip is checked before it is unpacked: its unpacked size, its number of files, and that no file path leads outside its folder.
- The build steps on GitHub that make a release are pinned to exact commits. The repository check fails when one is not.

## 1.20.0
- **New CVEs are found on the first day.** NVD names the affected product days or weeks after a CVE is published. Until then, Bworld Secure could not match that CVE to any device. Many new CVEs were missed this way, for example new Google Chrome CVEs.
- Bworld Secure now also reads the CVE record from CVE.org, the list that NVD copies. The record names the product and the versions on the first day.
- A new CVE is matched from its CVE.org record until NVD has product data. Product data from NVD is never replaced. Microsoft CVEs still come from the Microsoft feed.
- Only a product with a version to compare is used. A product name alone never marks a device as vulnerable.
- Apple CVEs for macOS, iOS and iPadOS are matched to the system version of the device.
- A CVE page shows **Matched with: CVE.org product data** and a link to the CVE.org record.
- **Settings > General > Use CVE.org product data for new CVEs** switches it on or off. It is on. It uses the same days and severities as the recent NVD CVEs.
- **New internet addresses:** `github.com` and `release-assets.githubusercontent.com`. CVE.org publishes its daily file there. **Test internet feeds** now tests them. If your proxy blocks them, the run goes on and the page says CVE.org was not read.
- The first run reads one file for each day and takes a few minutes longer. Later runs read only the new day.
- Expect more open vulnerabilities after this update. They were there before. They are now visible.

## 1.19.0
- **Live check, colours:** each device now shows what it answered itself. Green **Fixed**, red **Still vulnerable**, yellow **Restart needed**.
- **Restart needed** means the device still lacks a fix and a restart is waiting. The live check reads this from Windows and from the SCCM client. It only reads.
- New tiles count the three states. Select a tile to show only those devices. The CSV has the state and the restart as columns.
- A device row opens with the state of each line, and with who reported the waiting restart.
- **Make SCCM catch up:** when SCCM differs from a device, the tab offers a script, `Ask-SCCM-Client.vbs`. It asks the SCCM client on a computer to send its inventory again and to scan for updates.
- You run that script yourself, with the computer name as argument. Bworld Secure does not run it, and still only reads.

## 1.18.0
- **Live check:** ask devices directly whether the inventory is right. Filter a list on **Devices**, a vulnerability or **Fix first**, and select **Check live**.
- Bworld Secure asks each device from this server, 30 at once: first whether it is online, then its Windows build, installed updates and installed programs.
- The new **Live check** tab shows each device as **Same as the inventory**, **Inventory is old**, **Missed** or **No answer**, with what the inventory says beside what the device says.
- It shows how often SCCM, Intune and Defender were right, and exports the result as CSV.
- It only reads. It runs nothing on a device, changes no service and needs no Remote Registry service.
- It is off until you switch it on in **Settings > Live check**. The account that runs Bworld Secure needs administrator rights on the devices.
- The counts and reports do not change. The live result is shown beside the inventory.

## 1.17.0
- **Real names or masked names, for each key:** switch a key in the key list on the **API** tab at any time. It works at once, and the tool keeps its key.
- **More AI tools:** pick your tool on the **API** tab and copy its example: Claude Code, Claude Desktop, VS Code with GitHub Copilot, Cursor, Windsurf, Cline, Gemini CLI, LM Studio and Open WebUI.
- **Bridge file:** for AI tools that cannot use an address and start a program. Download `mcp-bridge.ps1` on the **API** tab. Claude Desktop now needs no Node.js.
- A tool with no MCP can use the OpenAPI description.

## 1.16.0
- **API:** your other tools can now read Bworld Secure data as JSON or CSV: Power BI, Excel, a SIEM, a ticket tool or your own scripts. Switch it on in **Settings > API and MCP**.
- **MCP:** an AI assistant, such as Claude or GitHub Copilot, can connect and answer questions in plain words. For example: "What should we patch first this week?"
- **New API tab:** status, keys, examples to copy for each tool, the list of questions, and recent requests.
- **Help page for people who connect:** open the API address in a browser. It has the steps and examples with your address filled in.
- It is off by default and read-only. It runs on its own port, so the page and its Settings stay on this computer.
- Each tool gets its own key. A key reads only what you tick, and masks device and user names unless you untick it.
- Other computers can connect only after you tick **Answer on the network** and run the one-time setup. That address uses HTTPS.
- The full guide is in `docs\API.md`.

## 1.15.0
- **Code pushed outside the company:** name your approved places in **Settings > Code scan**, such as `github.com/contoso`. The **Code** tab marks every project that is pushed anywhere else, with a count, a filter, and a high alert for each new one.
- The scanner now reads every place a project is pushed to, not only the first.
- **Find a library:** each scan saves the full list of libraries of each project. Type a library name on the **Code** tab to see every project, computer and owner that uses it. Copy the computer names or download a CSV.
- **SBOM:** download all libraries of a project as CSV or as a CycloneDX file. The scanner can save the same file with `-Sbom <folder>`.
- A project gets its library list at the next scan with the new kit. Select **Run now** once to write the new kit.

## 1.14.0
- New **Code scan**: checks the code projects on company computers for vulnerable libraries, known malicious packages, and passwords or keys left in the code. It covers npm, Python, .NET, Java, Go, Rust, PHP, Ruby, Dart, Elixir, Swift and GitHub Actions.
- **A kit to hand out:** each run writes a scanner and the library advisories to a shared folder. People start `Scan my code.cmd`, pick a folder, and get a report with every fix and a ready request for an AI coding assistant. The scanner sends nothing to the internet.
- **Every computer:** run `Scan-Code.ps1 -Discover -Quiet` with your deployment tool. It finds the projects on that computer.
- New **Code** tab: every project with its computer, owner, where the code is kept, and what to fix. CSV download.
- A new malicious package, or a library with a known exploited CVE, raises a critical alert.
- Off by default. Switch it on in **Settings > Code scan**.

## 1.13.0
- New **Alerts** tab: each run adds what changed, by severity. New known exploited CVEs, CVEs that became known exploited, new critical CVEs, CVEs likely to be exploited, a rise in exposed devices, items past due, and sources that were not read.
- **Mark as handled** takes an alert off the open count and records who did it. The tab shows the number of open critical and high alerts.
- **Watched devices:** name your key servers in **Settings > Alerts**, for example `DC*`. A new known exploited CVE on one of them is a critical alert.
- **Send alerts to a SIEM:** syslog by UDP or TCP, in CEF or JSON, with a **Send a test alert** button. Or write the alerts to `data\alerts.jsonl` for a SIEM agent. Both are off by default.

## 1.12.0
- **All results in one list:** each CVE page has a **Read result files** button. Select the .txt files the VBScript version saved. The page lists the computers by what fixes them, with **Copy names** for each fix and **Download as one file**.
- **`/merge` in the VBScript version:** `Detect-CVE-2026-21001.vbs /merge` reads every result file next to the script and saves `All-results.csv`. It has a Fix column, and vulnerable computers come first. `/merge:C:\Results` reads another folder.

## 1.11.2
- **Run now:** the page no longer says "Last run failed" for the first seconds of a new run. It showed that until the collector had started.

## 1.11.1
- **VBScript detection script, one file per computer:** run it with a computer name, for example `Detect-CVE-2026-21001.vbs PC001`. It saves the result as `PC001.txt` next to the script and opens no window. This fits tools that start one script per computer.
- `/out:C:\Results` saves in another folder. `/nofile` saves no file.
- A script error no longer opens a window. The result file says what went wrong.

## 1.11.0
- **Detection script in VBScript:** each CVE page has a second button, **Download VBScript version**. Use it where PowerShell is blocked. It runs the same checks through WMI and gives the same answers.
- Double-click the .vbs file to check this computer and see one message. Run it with cscript to check other computers or a list, with CSV output.
- Its exit code is 0, 1, 2 or 3 for not vulnerable, vulnerable, check, or no connection.

## 1.10.0
- New **Fix first** tab: the work list. Actions are ranked by the devices with a known exploited vulnerability they fix. Each action opens with its fix steps, every way to install it, **Show devices** and **Copy names**.
- **Left after this step** shows how many devices still have a known exploited vulnerability after each step.
- New list **Devices that cannot get a fix now**: Windows out of support, failed installs, waiting for a restart, no contact for 14 days, no update ring, ring errors. Each row has **Show devices** and **Copy names**.

## 1.9.5
- **Any patching method:** Bworld Secure no longer asks which tool patches a device. The setting **Windows updates on workstations come from** is gone. "Patched or not" comes from what each device reports, so it is the same for SCCM, Intune, WSUS and Windows Update.
- A Windows fix starts with **Not patched yet**: the devices that still need it, and how many are only in SCCM, only in Intune, or in both.
- The **In SCCM** and **In Intune** lines each report what that system knows. A device in both shows in both. A missing SCCM deployment is a plain fact, not a warning.
- **Get the fix** has a new part, **Install it on many devices**. It lists the steps for SCCM, Intune, WSUS, Windows Update and any other tool, for Windows updates, Microsoft updates and apps.

## 1.9.4
- **Workstations patched by Intune:** new setting **Windows updates on workstations come from** in Settings > Intune. Choose **Intune update rings** when your workstations are in both SCCM and Intune and Intune installs their Windows updates. The **In Intune** line of a Windows fix then covers those workstations too. Before, it left out every device that was also in SCCM.
- A Windows fix no longer warns **Not deployed in SCCM** in bold when every device that needs it gets its updates from Intune. When some do need SCCM, it says how many.

## 1.9.3
- **Download links from SCCM:** SCCM sites keep update file names under different table names. Bworld Secure now finds the right one from the database's own list of columns. When it finds no file, the run log records what SCCM holds, in counts only.
- The view `v_CIRelation` from 1.9.2 is no longer read. It was not needed.
- The saved copy of the Microsoft update data now survives a program update, so the first run after an update is about 40 seconds faster.

## 1.9.2
- **Faster Intune apps:** the Intune app inventory is now read once by a small compiled reader, not twice row by row. On a file with 450,000 app records this went from 140 seconds to 2 seconds.
- **Faster deployment status:** the SCCM deployment status now looks updates up by their SCCM ID and no longer joins the device and state views. It counts only the active clients of the run.
- **Download links from SCCM:** a monthly update is a bundle in SCCM, and its files hang on the updates inside the bundle. These are now read too. This needs read access to the view `v_CIRelation`. With `db_datareader` you already have it.
- **Run log:** new lines show how many device records were joined by Entra device ID, serial number and computer name, how long each SCCM detail read takes, and what SCCM holds when no download link is found.

## 1.9.1
- Settings: the cards now fall into the shortest column, so short cards leave no empty space under them. A card stays in its column when it grows, for example when a test result shows.

## 1.9.0
- **Read-only copy for other people:** Settings > Read-only copy writes the page and the newest results to a shared folder after each run. Other people open `Bworld Secure.html` there. The copy has no Settings and no buttons that change anything. It is off until you switch it on.
- **Updates install published releases:** Settings > Updates now installs the newest published release, not the newest code on the branch. Each release has passed the automatic checks. Choose **The newest code on the branch** to keep the old way.
- **Update record:** the update installs the exact code that **Check for update** showed. The log and Settings > Updates show the GitHub commit and the SHA-256 of the downloaded zip file, for your change record.
- **Automatic checks on GitHub:** every change is checked for script errors, runs the unit checks and the browser tests, and is checked by PSScriptAnalyzer.
- **Browser tests in the repository:** `tests\Browser-Tests.py` tests every tab, the Settings checks, the requests the page must refuse and the read-only copy.
- New `tests\Check-Repo.ps1`: script syntax, plain ASCII, needed files and the version number, with no network.

## 1.8.0
- **Scheduled run:** the run can now repeat every 1, 2, 4, 6, 8 or 12 hours, not only once a day. Set it in Settings > Data collection.
- **Run without a window:** Settings > Run without a window starts Bworld Secure at sign-in, or with the server, with no PowerShell window. `Start Bworld Secure.cmd` then only opens the browser.
- **Email when a run fails:** with the email summary on, you get an email when a run fails or a source was not read. Turn it off in Settings > Email summary.
- **Intune status on each Windows fix:** how many Intune devices need it and when they last checked in. With the new option **Read update rings**, also their update ring, the ring's wait and deadline, and the devices in no ring. This needs the DeviceManagementConfiguration.Read.All permission.
- New optional device column **Update ring**, and **Intune update ring** as a choice on the Groups tab.
- NVD data is downloaded at most once every 4 hours, so a second run soon after the first is faster.

## 1.7.0
- Faster runs. Writing the results took about 40 seconds for 5,000 devices and now takes about 5. Reading the Microsoft update data is skipped when Microsoft has not changed it since the last run.
- New **Groups** tab: devices by workstations and servers, department, manager, office, site, OU or operating system. Click a row to list its devices. **Copy names** copies the computer names of one group.
- New **Workstations and servers** box on the first page and in the report. Click a row to show only those devices.
- New **What changed** box on the first page: new vulnerabilities, vulnerabilities fixed on every device, and items newly past due, for the last day, 7 days or 30 days.
- New **Apps with no match** list on the Products tab: the most installed apps that match no product in the vulnerability data. Use it to find app name fixes to add.
- Devices have a new optional **Type** column.

## 1.6.0
- New: **Run log for support** in Settings. It shows a run log with server names, database names, accounts, IDs and addresses replaced by labels, and the time each step took. Copy or download it to ask for help. Nothing is sent.

## 1.5.2
- New logo on the page and the browser tab.
- New documents: how it works and troubleshooting.

## 1.5.1
- Fixed: SCCM devices showed no patch level. Bworld Secure now reads the full build with the patch level (UBR) from the OS Build column in SCCM.

## 1.5.0
- Reads the CM_SysSupport views, if you have them. Fill in **CM_SysSupport database** in Settings > SCCM (for example TOOLS).
- Each SCCM device then shows its owner, department, office, job title and manager. Lenovo devices show the model name instead of the machine type code.
- Department is now the owner's real department. The OU has its own column.
- Intune devices show the owner's name and job title too, when user details are on.
- New columns Owner, Job title, Office, Manager and OU. The Owner column is on by default when owners are known. CSV exports have them at the end.
- Search devices by owner name or office.

## 1.4.0
- Fix boxes show the SCCM deployment status of each update: where it is deployed, and how many devices failed, wait for a restart or are still installing.
- Copy failed and Copy restart needed buttons copy those computer names, ready for a collection.
- Each vulnerability now has an open-since date, days open and a due date. Set the fix-time targets per severity in Settings > Management report.
- New tile, filter and report line for vulnerabilities past your fix-time target. The report shows the average time to fix.
- Accept a risk on a CVE page or a device panel, with a reason and an end date. Accepted risks are left out of counts and the report until the end date. See the list in Settings.
- Email summary after each run: new known exploited CVEs, new CVEs, fixed CVEs and items past due. Set it up in Settings > Email summary.
- Warnings after a run when the data looks incomplete, for example a source with no devices or no installed software.
- App name fixes in Settings > General, for software whose installed name differs from the NVD product name.
- Optional code signing: sign every script with your certificate, now or after each update.
- Check for update now shows what is new.
- Fixed: ticking Include devices not seen could break the summary counts.
- Fixed: the report failed with Include possible matches ticked.

## 1.3.0
- Detection script per CVE: download a PowerShell script that checks named computers for that exact vulnerability. It only reads.

## 1.2.0
- Update button in Settings > Updates, from GitHub, a folder or a zip file. Keeps settings and data, saves a backup, and can go back.
- Version number on the Settings page.
- Saved passwords from older versions are converted to the new protection.
