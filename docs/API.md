# API and MCP

Bworld Secure can answer questions from your other tools and from your AI assistant. This guide covers setup, keys, every question you can ask, and how it is kept safe.

It is off until you switch it on. It is read-only: no path can change a setting, a device or a deployment.

| Door | For | You get |
|---|---|---|
| **API** | Power BI, Excel, a SIEM, a ticket tool, your own scripts | A list, as JSON or CSV |
| **MCP** | AI assistants, such as Claude or GitHub Copilot | An answer to a question in plain words |

Both doors read the same data and give the same numbers as the page.

## Where to find help

| Place | For | What |
|---|---|---|
| The **API** tab on the page | The administrator | Status, keys, ready-to-copy examples, recent requests |
| The help page at the API address | Everyone who connects | Steps and examples with your own address filled in. It opens without a key and holds no data. |
| This guide | Administrators and security teams | Setup, the network address and the safety rules |

## Switch it on

1. Open **Settings** and find **API and MCP**.
2. Tick **Switch on the API and MCP address**.
3. Select **Save**. The address is now `http://127.0.0.1:5529`.
4. Open the **API** tab.
5. Type the name of the tool or person and select **Make a key**.
6. Copy the key now. It is shown once.

At this point, only programs on the Bworld Secure computer can connect. This needs no setup and no administrator rights.

## Let other computers connect

Do this only when a tool on another computer needs the data.

1. In **Settings > API and MCP**, tick **Answer on the network**.
2. Optional: paste the thumbprint of a server certificate from your own certificate authority.
3. Optional: list the addresses that may connect under **Allowed addresses**.
4. Select **Save**.
5. Select **Set up the network address**. Windows asks for administrator rights once.

The address is now `https://<server name>:5529`. The setup does four things:

| Step | What | Undo |
|---|---|---|
| Certificate | Uses your certificate. With none, it makes a self-signed one for 2 years. | Delete it from the Personal store of the computer |
| Address | Lets the run account listen on the port | `netsh http delete urlacl url=https://+:5529/` |
| HTTPS | Ties the certificate to the port | `netsh http delete sslcert ipport=0.0.0.0:5529` |
| Firewall | Adds the inbound rule "Bworld Secure API" for that port | Delete the rule in Windows Firewall |

Run the setup again after you change the port or the certificate.

With a self-signed certificate, other computers must trust it. The **API** tab has a **Download the certificate** link. Add that file to the trusted root certificates of each computer that connects. A certificate from your own certificate authority needs no such step.

## Keys

- Make one key for each tool or person. Name it after its user.
- Remove a key to cut off that one tool. The others keep working.
- Bworld Secure saves only a hash of each key. Nobody can read a key back, so copy it when it is made.
- A key starts with `bws_`.
- There can be 50 keys.

Each key has two choices:

| Choice | Meaning |
|---|---|
| **Masked names** or **Real names** | Masked by default. Devices show as `device-1a2b3c4d5e`. User and owner names are left out. Switch a key in the key list at any time. It works at once, with no new key. |
| **May read** | Vulnerabilities and devices, Alerts, Code scan. Untick what the tool does not need. |

Send the key in a header: `Authorization: Bearer <key>`. The header `X-API-Key: <key>` works too.

### Windows sign-in in place of a key

Fill in **Windows group that needs no key**, for example `CONTOSO\Security Team`. Members of that group can then call the API paths with their Windows account. They see real names and may read everything. MCP always needs a key.

## Masked names

What an AI assistant reads goes to the company that runs the assistant. Masked names keep your device and user names out of it.

- The same device always gets the same masked name. An assistant can still count, compare and follow a device.
- To ask about one device, pass the masked name back.
- To get the real name, paste the masked name under **Find the real name** on the **API** tab.
- Alert titles and code scan answers are masked the same way.
- Each answer says `"namesMasked": true` or `false`.

Product names, versions, CVE IDs and counts are not masked.

## Connect an AI assistant

The assistant must run on a computer that can reach the address. A chat website in the cloud cannot reach a server inside your network.

On the **API** tab, pick your tool under **Your AI tool**. The tab shows the exact text to copy, with your address and key filled in.

| Your tool | How it connects |
|---|---|
| Claude Code, VS Code with GitHub Copilot, Cursor, Windsurf, Cline, Gemini CLI, LM Studio | Straight to the MCP address. Copy the example from the tab. |
| Another tool that asks for an MCP address | Address ending in `/mcp`, kind **HTTP** (also called Streamable HTTP), header `Authorization: Bearer YOUR_KEY` |
| Claude Desktop, and any tool that starts a program | Through the bridge file. See below. |
| Open WebUI, Copilot Studio, or a tool with no MCP | Through the OpenAPI description at `/openapi.json`, with the key as a Bearer key |

**Claude Code.** Run once in a terminal:

```
claude mcp add --transport http bworld-secure https://server.example:5529/mcp --header "Authorization: Bearer YOUR_KEY"
```

**VS Code with GitHub Copilot.** Put this in `.vscode/mcp.json`:

```json
{
  "servers": {
    "bworld-secure": {
      "type": "http",
      "url": "https://server.example:5529/mcp",
      "headers": { "Authorization": "Bearer YOUR_KEY" }
    }
  }
}
```

### The bridge file

Some AI tools cannot use an address. They start a program and talk to it. `mcp-bridge.ps1` is that program. It passes each message to Bworld Secure and the answer back. It reads only, keeps nothing and writes no file.

1. Download it from the **API** tab, or from `https://server.example:5529/mcp-bridge.ps1`.
2. Save it on the computer with the AI tool, for example as `C:\Tools\mcp-bridge.ps1`.
3. Add this to the MCP settings of the tool. For Claude Desktop: Settings, then Developer, then Edit Config.

```json
{
  "mcpServers": {
    "bworld-secure": {
      "command": "powershell",
      "args": ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "C:\\Tools\\mcp-bridge.ps1"],
      "env": { "BWS_URL": "https://server.example:5529/mcp", "BWS_KEY": "YOUR_KEY" }
    }
  }
}
```

The bridge needs Windows PowerShell. It refuses to send a key over plain HTTP to another computer. On a Mac or Linux computer, use `npx -y mcp-remote` in its place; the **API** tab has that example too.

Then ask, for example:

- Which servers still have a known exploited vulnerability?
- What should we patch first this week, and how many devices does each step fix?
- Is CVE-2021-44228 on any of our devices? What is the fix?
- Which code projects use log4j-core, and in which version?
- What changed since yesterday?

## Use the API

Every path is a GET request. The answer is JSON.

```
curl -H "Authorization: Bearer YOUR_KEY" "https://server.example:5529/v1/summary"
```

```powershell
$key = 'YOUR_KEY'
$r = Invoke-RestMethod -Uri 'https://server.example:5529/v1/fixfirst?limit=5' -Headers @{ Authorization = "Bearer $key" }
$r.items | Format-Table rank, action, devices
```

**Power BI or Excel:** select **Get Data**, then **Web**, then **Advanced**. Paste an address that ends in `format=csv`, such as `https://server.example:5529/v1/devices?format=csv&limit=5000`. Under **HTTP request header parameters**, add `Authorization` with the value `Bearer YOUR_KEY`.

### What you can ask

Each row is one MCP tool and one API path. They give the same answer.

| MCP tool | API path | What it answers | Filters | The key must allow |
|---|---|---|---|---|
| `summary` | `/v1/summary` | The counts of the last run. Start here. | | Vulnerabilities and devices |
| `search_vulnerabilities` | `/v1/vulnerabilities` | Vulnerabilities on your devices, highest risk first | `q`, `severity`, `known_exploited`, `min_devices` | Vulnerabilities and devices |
| `get_vulnerability` | `/v1/vulnerabilities/{id}` | One vulnerability: details, the fix for each product, and the devices | `device_limit` | Vulnerabilities and devices |
| `search_devices` | `/v1/devices` | Devices with patch status and counts, worst first | `q`, `known_exploited`, `servers_only`, `platform`, `patch_status`, `site`, `department` | Vulnerabilities and devices |
| `get_device` | `/v1/devices/{name}` | One device: what to fix on it, product by product | `vulnerability_limit` | Vulnerabilities and devices |
| `fix_first` | `/v1/fixfirst` | The ranked work list, one action for each product | `include_devices` | Vulnerabilities and devices |
| `possible_matches` | `/v1/possible` | CVEs that name software on your devices, where no version could be compared. Not confirmed: a person must check. | `q`, `severity`, `known_exploited`, `include_devices` | Vulnerabilities and devices |
| `list_alerts` | `/v1/alerts` | What changed in the last runs, newest first | `open_only`, `severity`, `days` | Alerts |
| `list_code_projects` | `/v1/code/projects` | Code projects with vulnerable libraries, malicious packages and passwords in the code | `q`, `only_with_findings`, `outside_approved_places` | Code scan |
| `find_library` | `/v1/code/libraries` | Every code project that uses a library, with the version | `q` (needed) | Code scan |

Lists take three more values:

| Add this | What it does |
|---|---|
| `limit=200` | How many rows you get. The default is 50. The most is 5000. |
| `offset=200` | Skips rows, for the next page. The answer holds `total`. |
| `format=csv` | Gives a CSV file in place of JSON. API only. |

Three pages open without a key and hold no data: `/` (the help page), `/v1` (the list of paths) and `/openapi.json` (an OpenAPI description, for tools that build a connector from it). `/v1/health` answers "ok" for monitoring.

### About the numbers

- The answers come from the last run. Each answer holds `dataFrom`, the time of that run.
- Devices not seen lately are left out, the same as on the page.
- Accepted risks are left out too.
- `demoData: true` means the devices are made up.

## When it does not work

| Answer | Meaning | What to do |
|---|---|---|
| 401 | No key, or the key is wrong or removed | Check the header. It must read `Authorization: Bearer`, then a space, then the key. |
| 403 | The key may not read this, or the address is not allowed | Make a key that may read it, or add the address under **Allowed addresses**. |
| 404 | No such path, vulnerability or device | Check the spelling. With a masked key, use the masked name. |
| 429 | Too many requests in one minute, or too many wrong keys from one address | Wait. After 20 wrong keys, an address waits 10 minutes. |
| 503 | Bworld Secure has no results yet | Wait for the first run to finish. |
| Certificate warning | The computer does not trust the server certificate | Add the certificate file to its trusted root certificates. For Node.js tools, set `NODE_EXTRA_CA_CERTS` to that file. |
| The **API** tab says "Switched on, but not running" | The port is in use, or the network setup was not run | Read the message on the tab. Pick another port, or select **Set up the network address**. |
| Nothing answers from another computer | The firewall, or **Answer on the network** is off | Run the setup again. Check the firewall between the two computers. |

Every request is written to `data\api-requests.log`: when, the result, which key, from which address, and what was asked. The **API** tab shows the last 25.

## How it is kept safe

| Rule | Detail |
|---|---|
| Off by default | Nothing listens until an administrator ticks the box. |
| Read-only | The API has no path that changes anything. It accepts GET, and POST only on `/mcp`. |
| Its own process and port | The page and its Settings stay on `localhost`. They cannot be reached through the API address. |
| No files | The API serves answers only. It serves no settings file, no results file and no log. |
| HTTPS on the network | The network address uses HTTPS only. Plain HTTP is used only on `127.0.0.1`. |
| A key for each tool | Stored as a SHA-256 hash. Removing a key works at once. |
| Least access | A key reads only the areas you ticked. Names are masked unless you untick it. |
| Limits | 120 requests each minute for each key by default. Wrong keys from one address are locked out for 10 minutes after 20 tries. |
| Allowed addresses | An optional list of addresses and ranges that may connect. |
| Other websites | A browser page from another site cannot call the MCP address. The API sends no header that lets another site read an answer. |
| A log | Every request is logged with the key name and the address. |
| Stops with the page | The API ends when Bworld Secure ends. |

### Two things to know before you connect an AI assistant

- **What the assistant reads leaves your network**, unless the assistant runs fully on your own computers. Keep names masked. Check your rules for sending vulnerability data to that provider.
- **Text in the answers comes from scanned computers.** A device name, a product name or a project name could be written to look like an instruction. Each answer tells the assistant to treat it as data. Because every tool only reads, such text cannot make Bworld Secure change anything.

### Files

| Path | What |
|---|---|
| `Api.ps1` | The API and MCP listener |
| `lib\Query.ps1` | Reads the results for an answer |
| `lib\ApiTools.ps1` | The list of tools and paths, and the MCP messages |
| `lib\ApiAccess.ps1` | Keys, masked names, allowed addresses |
| `lib\ApiSetup.ps1` | The one-time setup of the network address |
| `web\api.html` | The help page |
| `web\mcp-bridge.ps1` | The bridge file for AI tools that start a program |
| `data\api-keys.json` | The hashes of the keys, and the secret for masked names |
| `data\api-requests.log` | The request log. At 5 MB, the old log moves to `api-requests.log.1` and a new one starts. |
| `data\api-cert.cer` | The public part of a self-signed certificate, for other computers to trust |
