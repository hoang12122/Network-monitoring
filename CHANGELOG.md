# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added
- Acceptance kit for real equipment (`scripts/accept/accept.py`, `docs/ACCEPTANCE_VI.md`): ten checks that let Eye Horus do one real thing each (Wi-Fi scan, capture, failed SSH logins on this computer, Suricata, cable, switch over SNMP, Wazuh, OpManager, 8 hours of running) and compare it with an independent program. It says whether this build may be called Stable and packs a redacted report. It never scans or attacks another device.
- `eye_horus --field doctor`: what this computer and this build lack for each feature, with the command that fixes it.
- Evidence packages for incidents (`eye_horus --evidence`, or "Create evidence package" on an investigation case). The dossier, the records of Eye Horus and the files you add are copied byte for byte, each with its SHA-256, UTC time, origin and the person who did it. The custody log is a hash chain that also covers handing over and receiving; only the person who holds the evidence can add to it. `verify` finds changed, missing and added files and broken steps, and compares a fingerprint kept elsewhere. A package can be checked with `sha256sum` alone. Eye Horus sends nothing and does not sign packages. See `docs/EVIDENCE_VI.md`.
- Security cases (`Vụ việc` page, `eye_horus --hub cases`), a desk in the manner of AiSOC written in C++ inside Eye Horus: the alerts of every source about one device become one case with a verdict from fixed, visible evidence rules, ATT&CK techniques, steps to do, notes, history and a downloadable file. An AI opinion is optional; details it made up are pointed out. A case never runs, blocks or sends anything.
- One workflow for everything (`Quy trình` page, `eye_horus --hub next`): collect, detect, assess, respond, advise. It shows which parts work and one list of what to do next, most urgent first. Alerts of other systems now also lead to investigation steps.
- Zero Trust posture assessment (`eye_horus --advisor zerotrust`, or the "Assess Zero Trust" panel on the `Quét lỗ hổng` page). Eye Horus models what it has already seen — devices, open ports and flows from `--asm`, OASM and the latest checks — against Zero Trust's principles (authenticate every access, least privilege, microsegmentation, continuous verification, assume breach) and gives a 0–100 posture score. From the violations it builds a "vulnerability architecture": each weak point (an exposed admin port, a service reachable with no login, a flat segment with no microsegmentation, a plaintext channel) names the implicit trust it breaks, the Zero Trust fix, and the attack paths it opens across the network. For each weak point it suggests an authorized test (the tool and command, reusing the port catalogue) to prove the exposure, and lists the lateral-movement paths a foothold would open. Eye Horus runs nothing, never auto-exploits and never hacks back; every attack command keeps its `<host>`/`<subnet>`/`<user>` placeholders and is meant only for a system you are allowed to test.
- Incident response dossier for the defensive chain (`eye_horus --advisor incident <address>`, or a "Download incident dossier" button on each investigation case). From a suspicious address, Eye Horus assembles one coherent record — detect and confirm, collect evidence (with the exact capture and hash commands), analyse, contain and block the source (every block command carries its undo), patch, and watch egress (read-only commands to spot C2 or data leaving) — grounded in what it already found, with a timestamp, exported as Markdown to read and JSON for tooling. Eye Horus runs nothing and never hacks back; the operator runs each command and decides. The graphical interface downloads both files at once.
- The AI assistant can plan a pentest step by step. Give it a target in words (`eye_horus --advisor plan "<target>"`, or the "Plan" box on the Ask AI panel) and it produces a numbered plan — reconnaissance through careful manual verification — naming a tool, a command and what to look for at each step, grounded in what Eye Horus has already scanned (`--asm`, nmap/naabu/nuclei, OASM). You run each command yourself and decide whether to continue: Eye Horus never runs anything, never chains the steps into automatic recon-scan-exploit, and there is no auto-exploitation. Commands stay on internal or authorized addresses.
- The "Ask AI" security assistant now runs for free on a local model. By default it uses a language model served by [Ollama](https://ollama.com) on your own machine — no API key, no cost, and nothing leaves the computer. Eye Horus auto-detects Ollama at `http://localhost:11434` and picks an installed model (or set `EYE_HORUS_AI_MODEL`, or point elsewhere with `EYE_HORUS_OLLAMA_HOST`); when no local model is found, the interface and CLI show the one-time install command (`ollama pull llama3.1`). A real model cannot be embedded in the binary (it is gigabytes and must be downloaded), so the free path is a local model via Ollama; the rule-based advisor still works offline with no AI at all. A paid provider stays optional: leave `EYE_HORUS_AI_PROVIDER` unset (or `ollama`) for free local, or set `anthropic`/`openai` with a key. The assistant runs no tool and never auto-exploits.
- The "Ask AI" security assistant is now a usable chat. It reads what Eye Horus actually found — installed tools, open ports, vulnerabilities and CVEs from the `--asm` scan, alert count — and advises per situation: for each weakness, which tool and method to test it, then how to detect and fix it. The graphical interface has a multi-turn chat that carries the latest context into each question and shows the active provider and model. You can pick the provider (free local Ollama by default, or `EYE_HORUS_AI_PROVIDER=anthropic` with `ANTHROPIC_API_KEY`, or `openai` with `OPENAI_API_KEY`), the model (`EYE_HORUS_AI_MODEL`) and an optional OpenAI-compatible endpoint (`EYE_HORUS_AI_URL`); the panel states what to set. Nothing is sent except to the provider in use, no IP addresses or device names are included, any key stays local, and the assistant runs no tool and never auto-exploits. See `docs/TOOL_ASSISTANT_VI.md`.
- Links with other monitoring systems (`Liên kết` page, `eye_horus --hub`): Eye Horus reads Zabbix, Prometheus, Checkmk and OpManager, and joins them with its own monitoring, the ARP table, LLDP, local scans and OASM into one asset inventory. Each device gets a risk from 0 to 100 with its reasons, the root cause when a device in front of it is down, unknown devices and gaps in monitoring. Read-only, off until connected. OpManager follows its documentation and has not been tried on a real server. See `docs/INTEGRATIONS_VI.md`.
- Security log (`Nhật ký bảo mật` page, `eye_horus --hub events`), a small SIEM that is off by default: reads the login and firewall log of this computer, receives syslog on UDP 5514 from the local network, and finds password guessing, one source trying several devices, a login right after many failures, port scans, IDS alerts, failed `sudo` and new accounts. Each attack is attached to the device it hits, and to the attacking device when it is in the local network.
- Signs of automated attacks such as those of AI agent frameworks (ARTEX and others) in the security log: web scans and exposed files from nginx and Apache logs, several kinds of attack in a row, actions at machine speed, steps that join into one attack chain, local devices that call the API of AI services (DNS, Squid or Suricata logs), and much data sent out. Each comes with what to do. Eye Horus only reports. Tried with real nginx and dnsmasq logs on one computer and sample lines of the others, not with a real attack.
- Alerts of Wazuh and Elastic Security in the asset inventory, and optional sending of Eye Horus alerts as syslog to another SIEM in the local network.
- Link with [AiSOC](https://github.com/beenuar/AiSOC), an open source AI security operations platform: its open alerts, with its verdict, ATT&CK techniques and case, appear on the device they affect. Eye Horus alerts can be sent there after a preview. It uses the REST API only; none of its code (AGPL-3.0) is included. Written from the API reference of version 25.4 and tried with a simulated server, not with a real AiSOC.
- Automatic network map: Eye Horus asks the known local devices by SNMP, follows LLDP from switch to switch, and uses their MAC tables to find which port each computer is on. The map is coloured by risk, and the root cause search of the `Liên kết` page uses it. Tried with sample tables on real `snmpd` agents, not on physical switches.
- SNMP traffic charts of switches and routers, for each port, from 1 hour to 90 days. Busy ports, new errors, lost links and silent devices appear in the asset inventory. The SNMP account can be typed in the graphical interface.
- Metrics for Prometheus at `http://127.0.0.1:9477/metrics`, which Zabbix can read as well. Off by default.
- Scan a target machine from the graphical interface: the security assistant now has a "Scan a target machine" panel where you enter an IP, host name or range, press Scan, and see that machine's open ports and vulnerabilities with a suggested tool and test method for each. It drives the installed scanners through the native module (`POST /api/asm/scan`), stores the result, and shows which scanners are missing. Eye Horus only scans; it never exploits.
- Native attack-surface scanning written in C++ and embedded in Eye Horus (`eye_horus --asm scan <target>`, `--asm tools`, `--asm list`): it drives the real scanners installed on the machine (nmap, naabu, nuclei), parses their output, stores open ports and vulnerabilities in a local SQLite database, and feeds them to the advisor and the graphical interface, which then suggest a tool and a test method for each weakness. No Docker or separate OASM server is needed. The target is validated (host name, IPv4 or IPv4/CIDR only) so it cannot inject a command, the planned commands are printed before running, and Eye Horus runs scanners only — it never runs an exploit and never auto-exploits a CVE.
- `eye_horus --oasm up|status|key|down`: clone, configure and run a real local OASM (open-asm) with one command, on a Kali/Linux machine with Docker. It generates OASM's env files with fresh random secrets, starts the stack with Docker Compose, creates the first admin, a workspace and a scoped API key, and writes an env file Eye Horus reads. OASM's own worker runs the scanners; Eye Horus runs no scan itself and only operates the Docker/Git infrastructure. See `docs/TOOL_ASSISTANT_VI.md`.
- For each found weakness, the security assistant now suggests an offensive tool and a test method (hydra, Metasploit, sqlmap and others), for authorized testing only. Eye Horus runs nothing and never auto-exploits a CVE: the example commands keep their `<host>`/`<user>` placeholders, and the block is shown only for local, own or traced addresses.
- Graphical interface (`eye_horus --gui`): live traffic charts, devices, alerts, network map, packet capture with PCAP download, Wi-Fi, diagnostics and the security assistant, in Vietnamese and English. It opens in a window of its own or in the browser and answers this computer only. See `docs/GUI_VI.md`.
- View-only access from the internet through a Cloudflare Tunnel, on a temporary address or an own domain. Each invited person has a code that can be withdrawn.
- Step-by-step investigation in the security assistant (`--advisor investigate`, `--advisor trace <IPv4>`, key `3`, and the graphical interface): alerts and risky ports of each device become ordered steps to confirm, keep evidence, analyse, contain and recover, with an undo for each change. Nothing is run, and addresses outside the local network are never probed.
- Open vulnerabilities, with the connector that found each, and risky open ports from a self-hosted OASM server (Open Attack Surface Management) in those steps, through its REST API. Off until `EYE_HORUS_OASM_URL` and `EYE_HORUS_OASM_KEY` are set.
- Alerts and risky ports can be sent to that OASM server for review (`--advisor oasm-preview`, `--advisor oasm-send`, and a button with a preview in the graphical interface). Off until `EYE_HORUS_OASM_ASSET` is set, and never sent automatically: it includes addresses of the local network.
- More advice in the security assistant: exposed Docker, VNC, NFS, rsync, LDAP, cameras, MQTT, MikroTik, mail, DNS and printers; a tool for each open alert; missing firewall, ARP and file monitoring on Linux.
- 19 more tools in its catalogue, among them nuclei, httpx, naabu, testssl, trivy, yara, aide, arpwatch and sleuthkit.

### Changed
- The sidebar is grouped by function. Scanning and step-by-step investigation have their own pages, apart from the security assistant.
- Builds on Linux use libcurl when the system has it (`NETMON_AUTO_HTTPS`), so OASM, AI and the new links work without an extra option.
- The packaged launchers open the graphical interface. The terminal interface stays available with `--terminal` and is used when there is no desktop.
- "Eye Horus (Administrator)" on Windows opens the graphical interface; `eye-horus-admin.cmd --prompt` still opens a command window.

### Fixed
- Logins that happen while `journalctl` is still opening a large system journal are no longer missed on the security log page.

## [2.0.0-rc15] - 2027-01-01

Eye Horus 2.0 is merged into `main`. Checks on physical hardware (Wi-Fi adapters, lab switches, RF registers) and an independent audit are still pending, so this stays a release candidate.

### Added
- Automatic monitoring every 5/15/30/60 s, six device health states, P95 RTT, jitter and ICMP loss.
- SQLite operations journal with per-service SLI, alert state and 90-day retention.
- Network, packet, SNMP, ICMP, MAC, Wi-Fi and RF diagnostics, and the single `eye_horus` executable that starts every mode.
- Full Vietnamese text for the network screen, device health and cycle status.
- `eye_horus --field`: Wi-Fi survey of access points in range, capture to PCAP files without application content, and a physical link map from LLDP, CDP and the LLDP-MIB of switches. See `docs/FIELD_GUIDE_VI.md`.
- RSSI and frequency on Windows, noise floor and receive rate on Linux, frequency on macOS.
- Packet capture on Windows without installing anything, through the built-in Packet Monitor (Windows 10 2004 or later, Administrator). Npcap is used when present.
- RF screen: nearby access points (`S` scans) and the physical link map (`3`).
- Packages that run without installing anything else: a Windows installer and ZIP, and `.deb`, `.rpm` and `.tar.gz` for Linux. CI installs and runs them on clean systems.
- Security tool assistant (`--advisor`, key `O`): finds the tools installed on Kali and other systems, suggests one for each open port or alert, and explains defensive and offensive tools for authorised testing. Optional AI questions, off by default. See `docs/TOOL_ASSISTANT_VI.md`.
- SNMPv2c and SNMPv3 queries in the Windows build.
- CI for Core and Full builds on Linux, macOS and Windows.

### Fixed
- SLI error budget was not exactly zero on ARM64 and newer x86-64 builds.
- The journal could not be opened below a symlinked directory, which broke every journal feature in the macOS temp directory.
- Windows build: `winsock2.h` and `ws2tcpip.h` now come before `iphlpapi.h`.
- `--smoke` no longer writes simulated samples into the real journal.
- Vietnamese status text was cut off in the device table.

## [1.0.0] - 2026-12-14

### Added
- Implemented `netmonitor` across all five team modules (`NetworkDevice`, `DeviceManager`, `AppState`, `NetworkMonitor`, `PingMonitor`, `TcpPortMonitor`, `SimulationMonitor`, `LANScanner`, `PortScanner`, `AlertRecord`, `AlertManager`, `StatisticsManager`, `StorageService`, `AppController`, `Dashboard`).
- CLI flags `-h`/`--help`, `-v`/`--version`, `--data-dir <path>`, and `--smoke` in `src/main.cpp`.
- FTXUI dashboard `[Enter]` Device Details modal (`[E]` Edit, `[T]` Toggle, `[Esc]` Close), `[L]` English / plain ASCII Vietnamese UI toggle, and padded table columns with guaranteed gutters.
- Universal live sample targets (`127.0.0.1`, `1.1.1.1`, `8.8.8.8`) in `data/devices.csv`.
- Cross-platform live OS networking (`IcmpSendEcho` / `WinSock2` on Windows, `SOCK_RAW` with unprivileged `SOCK_DGRAM` ICMP fallback and `select()` TCP on Linux/macOS) plus `/24` LAN discovery skipping loopback and prioritizing physical adapters over virtual/VPN and APIPA (`169.254.x.x`) interfaces.
- Static-CRT (`/MT`) Windows Release configuration (`msvc-release`) so `netmonitor.exe` runs without the VC++ Redistributable, plus CI checks (`clang-format`, class-only `no struct` check, Debug + Release `ctest`, and `netmonitor --smoke`).
- Cross-tested GoogleTest suite (`55` test cases: `tests/device_cases.cpp` 11, `tests/monitor_cases.cpp` 17, `tests/scan_alert_cases.cpp` 7, `tests/storage_stats_cases.cpp` 20).
- Contributor guide, pull request template, issue forms, architecture overview (`docs/architecture.md`), ADR (`docs/adr/0001-architecture-and-conventions.md`), and development diary (`docs/dev-diary.md`).

### Fixed
- Joined `LANScanner` / `PortScanner` worker threads safely with concurrency bounds, cleared `failureCounts_` on `AlertManager` recovery, added `removeByIp()`, and rejected TCP port `0` / invalid numeric rows in `StorageService::loadProbes()`.
- Added single-line FTXUI modal inputs, selection synchronization across CRUD actions, localized validation/alert/status strings in Vietnamese mode, and 100-column side-pane shrink support in `Dashboard.cpp`.
- Removed redundant `ftxui::screen` and `ftxui::dom` link entries in `CMakeLists.txt` to eliminate macOS duplicate-library linker warnings.

[1.0.0]: https://github.com/hoang12122/Network-monitoring/releases/tag/v1.0.0
