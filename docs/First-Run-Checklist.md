# Bworld Secure: first-run checklist

Use this on <SCCM server> the first time you run Bworld Secure.

## Before you start

You need:

- [ ] SQL read access for <run account> on <CM_XXX> (from the DBA)
- [ ] Tenant ID, client ID and a certificate thumbprint or client secret (from the Entra admin)
- [ ] Outbound HTTPS open to the hosts in the Permission Request
- [ ] Optional: an NVD API key

## Steps

1. **Copy the folder.** Copy the Bworld Secure folder to the server, for example `D:\Tools\BworldSecure`.

2. **Unblock the files.** Open Windows PowerShell and run:

   ```powershell
   Get-ChildItem -Path D:\Tools\BworldSecure -Recurse | Unblock-File
   ```

3. **Start Bworld Secure.** Sign in to the server as <run account>. Double-click `Start Bworld Secure.cmd`. A PowerShell window opens and your browser opens `http://localhost:5525/`. Keep the window open while you use the page.
   - On start, Bworld Secure locks its folder to SYSTEM, Administrators and <run account>. The PowerShell window shows "Locked ...".
   - Secrets you save can only be read by <run account>. Always start Bworld Secure as that account.

4. **Open Settings.** Select the **Settings** tab.

5. **Fill in General.**
   - Proxy address, if the server uses one.
   - NVD API key, if you have one.
   - Select **Test internet feeds**.
   - **Pass:** each feed line shows `OK`.

   The Test buttons use the values on the screen. You do not need to save first.

6. **Fill in SCCM.**
   - Tick **Read SCCM**.
   - SQL server: `<SQL server>` (add `\instance` or `,port` if needed).
   - Site database: `<CM_XXX>`.
   - Sign in with: **My Windows account** (the account running Bworld Secure).
   - Collections to show: optional words, for example `Patch, Servers`. Blank shows all custom collections.
   - Leave **Encrypt the SQL connection** on and **Trust the SQL server certificate** off.
   - Select **Test SCCM connection**.
   - **Pass:** "Connected" and a count of active SCCM clients close to what the console shows.
   - If the test says the certificate is not trusted, ask the DBA. Tick **Trust the SQL server certificate** only if they agree.

7. **Fill in Azure app.** Intune and Defender share this sign-in. The **Help** tab has the request for the security team and a table of where each value comes from.
   - Cloud: **Commercial**, unless you are on a US Government cloud.
   - Tenant ID and Application (client) ID.
   - Sign in with: **Certificate** or **Client secret** (paste the secret).
   - For a certificate, select **Find certificates on this server**, then **Use** next to the certificate.

8. **Fill in Intune.**
   - Tick **Read Intune** and **Read installed apps**.
   - Tick **Read user department and office** if User.Read.All was granted.
   - Select **Test Intune connection**.
   - **Pass:** "Signed in to Microsoft Graph. Managed device read works."

9. **Fill in Defender.**
   - Tick **Read Defender**.
   - Select **Test Defender connection**.
   - **Pass:** "Signed in to the Defender API. Machine read works."

10. **Turn off demo data.** In **General**, clear **Use demo data** if it is ticked.

11. **Save.** Select **Save settings**. Secrets are encrypted when saved. After saving, the secret boxes show "Set" but stay blank.

12. **Run now.** In **Data collection**, select **Run now**. The header shows each step. A first run takes a few minutes. It takes longer without an NVD API key.
    - **Pass:** Data collection shows "Done in ... s" with device counts.

13. **Check the results.**
    - [ ] No red or yellow banner at the top of the page.
    - [ ] **Coverage** shows device counts close to SCCM, Intune and Defender.
    - [ ] Pick 3 devices. The OS build and last seen match the SCCM console or Intune.
    - [ ] Pick 3 CVEs. The affected devices broadly match the Defender portal.

14. **Let colleagues in (optional).** Open **Settings > This page**.
    - Type a Windows group in **Viewers group**, for example `<DOMAIN>\<viewers group>`. Its members read, filter and export.
    - Type a Windows group in **Administrators group** if other people must change settings. <run account> is always an administrator.
    - Select **Check the groups**, then **Save settings**.
    - **Pass:** "Windows knows the viewers group." A member of that group opens `http://localhost:5525/` on the server and sees the lists, with no Settings tab.
    - With no group, only <run account> can open the page.

15. **Turn on the scheduled run (optional).** In **Data collection > Scheduled run**, keep **Once a day** and choose a time outside business hours. Select **Turn on scheduled run**. This creates the scheduled task `Bworld Secure - Collect`.
    - With your Windows password, the run also happens when you are signed out. Bworld Secure does not keep the password.
    - Without it, the run only happens while you are signed in.
    - To stop it, select **Turn off scheduled run**, or delete the task in Task Scheduler.

## Where things are

| Item | Location |
|---|---|
| Settings (secrets encrypted) | `D:\Tools\BworldSecure\config.json` |
| Results | `D:\Tools\BworldSecure\data\` |
| Logs (last 30 kept) | `D:\Tools\BworldSecure\data\logs\` |
| Last run log | Shown at the bottom of **Settings** |

## If something fails

1. Read the error next to the Test button, or in the run status at the top of the page.
2. Copy the log text shown at the bottom of **Settings**.
3. Send the error and the log text to <support contact>.

Do not send `config.json`, secrets, certificate files or the `data` folder. The log contains no secrets.

## To stop or remove

- **Stop:** close the PowerShell window.
- **Remove:** turn off the scheduled run and **Run without a window**, then delete the folder. See the rollback plan in the Change Request for the rest.
