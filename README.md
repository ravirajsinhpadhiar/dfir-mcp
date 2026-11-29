<h1 align="center">dfir-mcp</h1>

<p align="center">
  <b>Digital forensics for AI agents.</b><br>
  An MCP server and CLI that parses Windows forensic artifacts <b>read-only</b>,<br>
  and attaches a file hash and a list of limitations to every answer.
</p>

<p align="center">
  <a href="https://github.com/ravirajsinhpadhiar/dfir-mcp/actions/workflows/tests.yml"><img alt="tests" src="https://github.com/ravirajsinhpadhiar/dfir-mcp/actions/workflows/tests.yml/badge.svg"></a>
  <img alt="Python 3.10+" src="https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white">
  <img alt="MCP server" src="https://img.shields.io/badge/MCP-server-6E56CF">
  <img alt="read-only" src="https://img.shields.io/badge/evidence-read--only-2E7D32">
  <a href="LICENSE"><img alt="MIT licence" src="https://img.shields.io/badge/licence-MIT-blue"></a>
</p>

---

Illustrative session; every number comes from the bundled test hives:

```text
You:    Did anyone plug a USB stick into this machine and run something from it?
Agent:  → file_info(SYSTEM)                  sha256 327b5f8e…  type registry_hive
        → registry_usb(SYSTEM)               SanDisk Cruzer, serial 200608767007B7C08A6A
                                             connected 2020-03-17 14:02 UTC, removed 14:23 UTC
        → registry_execution(SYSTEM)         BAM: 55 programs with last-run times
        → registry_execution(NTUSER.DAT)     UserAssist: what the user launched from Explorer
        → build_timeline([SYSTEM])
          "The stick was connected at 14:02. BAM shows … Note: ShimCache times are file
           modification times, not run times, so they are not used for this sequence."
```

## Why

A general-purpose AI agent cannot read an `.evtx` file, an offline registry hive or a `.lnk` shortcut, and when it guesses it gives you no way to check the answer. `dfir-mcp` gives the agent real parsers and makes every answer traceable and honest:

| Guarantee | How |
|---|---|
| **Traceable** | Every result carries an `evidence` block: path, size, SHA-256, parser, tool version, examination time. Timeline rows carry the hash of the file they came from. |
| **Honest about limits** | Every result carries `limitations`: what the artifact cannot prove. ShimCache times are labelled as file-modification times, BAM retention is stated, UserAssist's Explorer-only scope is stated. |
| **Never writes to evidence** | SQLite is opened `mode=ro&immutable=1`; hives, logs and shortcuts are opened for reading only. A test checks bytes, mtime and the surrounding folder are unchanged after parsing. |
| **Jailed** | With `DFIR_MCP_ROOT` set, the server refuses to read or write anything outside the case folder. Reports are written only as new files, never over existing ones. |

```mermaid
flowchart LR
    A[AI agent<br/>Claude, Cursor, any MCP client] -- MCP over stdio --> S[dfir-mcp server]
    S --> J{DFIR_MCP_ROOT<br/>jail}
    J --> P1[EVTX parser]
    J --> P2[Registry parsers<br/>autoruns · execution · USB]
    J --> P3[LNK parser]
    J --> P4[Browser history]
    P1 & P2 & P3 & P4 --> R[Result<br/>+ evidence block SHA-256<br/>+ limitations]
    R --> T[UTC timeline / CSV]
```

## Tools

| Tool | Artifact | What it returns |
|---|---|---|
| `file_info` | any file | MD5, SHA-1, SHA-256, detected type, which tool to use next |
| `evtx_summary` | Windows `.evtx` | record count, time span, channels, count per event ID, notable IDs called out |
| `evtx_query` | Windows `.evtx` | records filtered by event ID, UTC window and text, with paging |
| `registry_key` | any offline hive | values, subkeys and last-written time of one key |
| `registry_autoruns` | `NTUSER.DAT`, `SOFTWARE` | Run, RunOnce and Winlogon autostart entries |
| `registry_execution` | `NTUSER.DAT`, `SYSTEM`, `Amcache.hve` | program-execution evidence: **UserAssist**, **BAM**, **ShimCache**, **Amcache** (with SHA-1), each row labelled with what its timestamp means |
| `registry_usb` | `SYSTEM` | USB mass-storage devices: vendor, product, serial, first installed, last connected, last removed |
| `lnk_info` | `.lnk` shortcut | target path, target times, volume serial and type, network share, origin machine name |
| `browser_history` | Chrome/Edge/Brave `History`, Firefox `places.sqlite` | visits and (Chromium) downloads |
| `build_timeline` | any of the above | one UTC-ordered timeline, optional CSV, each row tagged with its source hash |

## Install

```bash
pip install git+https://github.com/ravirajsinhpadhiar/dfir-mcp
```

Python 3.10 or newer. Pure Python with no Windows APIs, so Windows evidence can be examined from a Linux or macOS workstation. CI runs on Linux.

## Connect an agent

**Claude Code**

```bash
claude mcp add dfir -e DFIR_MCP_ROOT=/cases/2026-014 -- dfir-mcp serve
```

**Claude Desktop, Cursor, or any MCP client**

```json
{
  "mcpServers": {
    "dfir": {
      "command": "dfir-mcp",
      "args": ["serve"],
      "env": { "DFIR_MCP_ROOT": "/cases/2026-014" }
    }
  }
}
```

`DFIR_MCP_ROOT` is optional but strongly recommended: when set, the server refuses to read or write anything outside that folder.

## Use without an agent

Every tool is also a CLI command with JSON output, so results can be scripted, diffed and attached to a report.

```bash
dfir-mcp info security.evtx
dfir-mcp evtx-summary security.evtx
dfir-mcp evtx-query security.evtx --id 4624 --id 4625 --start 2016-07-08T18:00:00Z --limit 20
dfir-mcp autoruns NTUSER.DAT
dfir-mcp execution SYSTEM --contains powershell
dfir-mcp execution Amcache.hve --contains .exe --limit 50
dfir-mcp usb SYSTEM
dfir-mcp lnk "Recent/report.docx.lnk"
dfir-mcp reg-key NTUSER.DAT 'Software\Microsoft\Windows\CurrentVersion\Run'
dfir-mcp browser History --contains download
dfir-mcp timeline security.evtx History NTUSER.DAT SYSTEM --csv timeline.csv
```

<details>
<summary>Example output: <code>dfir-mcp usb SYSTEM</code> on the bundled test hive</summary>

```json
{
  "evidence": {
    "sha256": "327b5f8ef6aac317d5ab35ddec2aa3fb4fba008559768353347a5ca4d660f058",
    "parser": "regipy USBSTOR plugin",
    "tool": "dfir-mcp 0.2.0"
  },
  "devices": [
    {
      "vendor": "Ven_SanDisk",
      "product": "Prod_Cruzer",
      "serial": "200608767007B7C08A6A&0",
      "friendly_name": "SanDisk Cruzer USB Device",
      "first_installed_utc": "2020-03-17T14:02:38.955490+00:00",
      "last_connected_utc": "2020-03-17T14:02:38.946628+00:00",
      "last_removed_utc": "2020-03-17T14:23:45.504690+00:00"
    }
  ],
  "limitations": [
    "Covers USB mass-storage devices only (USBSTOR); phones in MTP mode and other device classes are not listed.",
    "To tie a device to a user, combine this with MountPoints2 in that user's NTUSER.DAT.",
    "..."
  ]
}
```
</details>

## Reading execution artifacts correctly

These four artifacts are the most common source of wrong conclusions in Windows forensics. `registry_execution` puts the meaning next to the data so the agent cannot quietly treat them as equal:

| Artifact | Hive | The timestamp means | Proves execution? |
|---|---|---|---|
| UserAssist | `NTUSER.DAT` | last launch through Explorer | Yes, for Explorer launches only |
| BAM | `SYSTEM` | last run (Win10 1709+, about a week of history) | Yes |
| ShimCache | `SYSTEM` | **file's last-modified time** | No (Win10+): shows Windows saw the file |
| Amcache | `Amcache.hve` | entry last written, near first run or install | Suggests, does not prove alone |

ShimCache is therefore left out of `build_timeline`.

## Working practice

Work on forensic copies, not originals, and keep your own chain-of-custody record. The hashes this tool reports identify the file it read; they do not replace acquisition hashes taken with a write blocker.

## Limits

- Not yet parsed: Prefetch, SRUM, `$MFT`, `$UsnJrnl`, jump lists, shellbags, Linux and macOS artifacts. See the roadmap.
- Registry transaction logs (`.LOG1`, `.LOG2`) are not replayed.
- Browser databases are read without their `-wal` file, so the most recent activity may be missing.
- Deleted records are not carved.
- EVTX parsing is pure Python: roughly 200 to 300 records per second, so very large logs take minutes.
- Autoruns covers registry Run-style keys only, not services, scheduled tasks or WMI persistence.
- USB history covers mass-storage (USBSTOR) devices only.

## Roadmap

- [x] EVTX, registry keys and autoruns, browser history, timeline (0.1)
- [x] Execution evidence (UserAssist, BAM, ShimCache, Amcache), USB devices, LNK shortcuts, registry rows on the timeline, CSV output jail (0.2)
- [ ] Prefetch (including Windows 10 compressed format)
- [ ] Jump lists and shellbags
- [ ] SRUM network and application usage
- [ ] `$MFT` and `$UsnJrnl` file-system timeline
- [ ] Registry transaction-log replay
- [ ] Linux artifacts (auth logs, journald, bash history)

Ideas and artifact requests are welcome in [issues](https://github.com/ravirajsinhpadhiar/dfir-mcp/issues).

## Develop

```bash
git clone https://github.com/ravirajsinhpadhiar/dfir-mcp && cd dfir-mcp
pip install -e ".[dev]"
ruff check src tests
pytest
```

Tests run against real public sample artifacts; see [`tests/data/README.md`](tests/data/README.md) for where each one comes from. Contributions follow [CONTRIBUTING.md](CONTRIBUTING.md); security reports follow [SECURITY.md](SECURITY.md).

## Cite

If you use dfir-mcp in research, please cite it with the metadata in [`CITATION.cff`](CITATION.cff) (GitHub's "Cite this repository" button gives BibTeX and APA).

## Credits

Built on [python-evtx](https://github.com/williballenthin/python-evtx), [regipy](https://github.com/mkorman90/regipy) and [LnkParse3](https://github.com/Matmaus/LnkParse3). Artifact meanings follow the SANS FOR500 Windows Forensic Analysis poster.

## Licence

MIT. Built by [Ravirajsinh Padhiar](https://ravirajsinhpadhiar.github.io), Assistant Professor of cybersecurity, Marwadi University.
