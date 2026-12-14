# Changelog

Settings > Updates shows the notes for every version newer than the one you run.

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
