# Notice: new read-only vulnerability dashboard (Bworld Secure)

**To:** IT team, Security team
**From:** <your name>
**Date:** <date>

## What

We are adding Bworld Secure, a small read-only tool on <SCCM server>. It compares the latest public vulnerability data with the devices in SCCM, Intune and Defender. It shows which vulnerabilities are on our devices, how many devices each affects, and which to fix first.

## When

<date>, <start time> to <end time>. Change number: <change number>.

## Impact

- **None on users or devices.** Bworld Secure only reads data. It changes nothing in SCCM, Intune, Defender or on any device.
- No restarts and no outage.
- A light read on the SCCM database once a day, outside business hours.
- The page is local to the SCCM server. It is not reachable from the network.

## Contact

Questions or concerns: <your name>, <email / phone>.
