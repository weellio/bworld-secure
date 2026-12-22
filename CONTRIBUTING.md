# Contributing

Thank you for helping. Bug reports, fixes and small features are welcome.

Bworld Secure is under the [PolyForm Internal Use License](LICENSE). When you send a change, you agree that Bworld may use it and license it as part of Bworld Secure.

## Report a bug

Open an issue and include:

- The version, from **Settings > Updates**.
- What you did, what you expected and what happened.
- The cleaned run log from **Settings > Run log for support**.

Read the log before you post it. Never paste `config.json`.

For a security problem, follow [SECURITY.md](SECURITY.md) and do not open a public issue.

## Rules for code

These keep the tool safe to run on a production server.

| Rule | Why |
|---|---|
| Read-only | Never write to SCCM, Intune, Defender or a device. SQL is SELECT only. Graph and Defender calls are GET only. |
| Windows PowerShell 5.1 | No PowerShell 7 syntax, no modules, no installs. |
| ASCII only in `.ps1` files, no BOM | PowerShell 5.1 reads other characters wrongly. |
| No new outbound hosts | Each host must be approved by a firewall team. A new host needs a line in `docs\Permission-Request.md`. |
| Every setting has a control in Settings | Nobody should edit `config.json` by hand. |
| Validate every setting on the server | See `Merge-VdPostedConfig` in `Serve.ps1`. |
| No real data in tests or demo code | Use made-up names. Never commit `config.json` or the `data` folder. |

## Try your change

1. Run the unit checks:

   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File tests\Run-Tests.ps1
   ```

2. Run a demo collection. It needs internet access, but no SCCM, Intune or Defender:

   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File Collect.ps1 -Demo -DemoSize 5000
   ```

3. Start the page with `Start Bworld Secure.cmd` and look at your change in the browser.

4. Run the repository checks and the browser tests:

   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File tests\Check-Repo.ps1
   python tests\Browser-Tests.py
   ```

   The browser tests need Python and Playwright (`pip install playwright`, then `playwright install chromium`).

GitHub runs the same checks on every pull request.

## Send a pull request

- Keep one change per pull request.
- Add a line to `CHANGELOG.md`.
- Update `README.md` and the files in `docs\` when behavior, permissions or hosts change.
- Say how you tested it.

How the parts fit together is in [docs/How-It-Works.md](docs/How-It-Works.md).
