# Security

Bworld Secure reads device and vulnerability data. A flaw in it matters, so please report one privately.

## Report a problem

1. Open the repository on GitHub.
2. Select **Security > Report a vulnerability**.
3. Say what you found, which version, and how to repeat it.

Do not open a public issue for a security problem. Do not include real device names, user names, server names or secrets in a report. Use demo data to show the problem when you can.

## What to expect

- This is a small project with no paid support. Reports are read as time allows.
- A confirmed problem is fixed in a new version and listed in [CHANGELOG.md](CHANGELOG.md).

## Supported versions

Only the newest version gets fixes. Update with **Settings > Updates** before you report.

## How Bworld Secure protects itself

The design is in [docs/Security-Review.md](docs/Security-Review.md). The short form:

- It only reads from SCCM, Intune and Defender.
- The page answers only on `localhost`.
- Secrets are encrypted with Windows DPAPI for one Windows account.
- Results stay in the `data` folder on the server. Nothing is sent anywhere, except the email summary you turn on yourself.
