# BlackSwan

**Commercial alert and defence system against phishing, fake websites, redirects, man-in-the-middle attacks, takeover scams and intrusion — built on [GuardYourPhone](https://github.com/BajanBob/GuardYourPhone).** For Android, iPhone and the web, with a desktop host agent and a MATLAB analysis toolkit. Made for global use: no feature is tied to one country or carrier.

## What it does

| Tab | Protection |
|---|---|
| **Phone** | Everything from GuardYourPhone, plus **known spy-app and stalkerware detection** (by package name and signing certificate, from the daily feed) known-malware file matching and the **remote-control trojan pattern** (a sideloaded app with Accessibility plus device-admin, overlay or debugging access, as used by TZRat): security patch age and maker support, screen lock, encryption, verified boot and bootloader, root signs, USB debugging, apps with powerful access (accessibility, device admin, notification access, sideloaded, SMS / microphone), added certificates, proxies, Private DNS, Advanced Protection, Samsung Auto Blocker, a protection checklist (now with theft protection, Identity Check, passkeys and iPhone Stolen Device Protection), restart reminders at 5 am and 7 pm, service codes and a copyable report. |
| **Links** | Phishing probability for any link, from a paste, a **QR-code photo** or **Share → BlackSwan** from any Android app: typosquats and lookalikes, homograph (punycode) domains, `@` tricks, raw-IP hosts, redirect chains (followed and scored), shorteners, abused domain endings, free hosting, risky downloads and double extensions. |
| **Messages** | **Real-time scam guard** (Android, opt-in): checks new texts, chats and emails as they arrive, even with BlackSwan closed, and warns straight away. Scam-message and **whole-conversation** scanner (spots the hook → trust → isolate → pressure → payment playbook, task / job scams, romance and “wrong number” openers) for email, SMS, chat and pop-ups: remote-access takeovers (AnyDesk, TeamViewer, ScreenConnect…), ClickFix “paste and run”, one-time-code theft, refund and rebate phishing, “turn on Accessibility” and install-this-.apk trojan lures, payroll and 13th-month pay redirection, “Are you at your desk?” openers, instructions that trick AI coding assistants into copying your code elsewhere, requests to type a WhatsApp, Signal or Telegram code or scan a QR code to “vote” or for “support” (linked-device hijacks), MFA fatigue, gift-card / crypto / wire demands, invoice and bank-detail fraud, sextortion, delivery, investment and authority scams; every link inside is scanned too. |
| **Network** | Intrusion monitor that learns your normal towers, Wi-Fi access points, router and DNS, then flags fake towers (unusually strong new tower, changed tower identity, forced 2G), evil-twin hotspots (same name open and locked, unfamiliar access-point maker), router and DNS changes, proxies and captive portals. Plus ARP-spoofing analysis for computers and certificate pinning. |
| **ARTEX Shield** | Finds traces of ARTEX, the AI attack framework used against banks, governments and software firms worldwide since 2026, and tools built on it (AntiFox): its user agents, servers and TLS fingerprints, its “burst, then think” request rhythm, password spraying (and machine-steady guessing), stolen-app-secret sign-ins, attack-tool mixing, source-map and config harvesting, callback/tunnel services, AI-model calls from servers, AWS DryRun mapping, app credential and role changes, lateral-movement fan-out and “artx” working files in your web, proxy, firewall, EDR and cloud logs; **Intrusion Watch**: web shells in use (scripts in upload folders, “zz” PHP implants, command parameters), web servers running bursts of shell commands, credential-file reads, privilege-escalation checks, SSH keys added, files posted to webhooks, and industrial-controller protocols (Modbus, S7, EtherNet/IP, DNP3, OPC UA…) reached from the internet or swept internally; **NemesIIS watch** for IIS servers (exploit requests in IIS logs, w3wp.exe running discovery commands, o_*.txt output and _vti_*.aspx shells); **ransomware precursors** (security software stopped, kernel drivers loaded from user folders, Defender switched off, shadow copies and backups deleted); **AI coding-agent repo theft** (a just-added remote receiving the whole repository); **fake AI agent skills** and Windows process names running from the wrong folder; **checkout card skimmers** (Content-Security-Policy reports from payment pages); **Microsoft 365 tenant takeover through partner admin access** (Temporary Access Passes, new top admins, bulk password resets); **Mac fake-update stealers** (pasted Terminal commands that download and run a program, keychain dumps, RPG Stealer traces); **Halo2Shell** attacks on HaloPSA; **SOGo webmail file reads** and one address opening many mailboxes; **exposed AI-agent servers** (UI-TARS MCP servers, LiteLLM keys made from the internet or with huge budgets); a pre-emptive hardening checklist; a leaked-secrets check; a block list. |
| **Briefing** | Daily global threat briefing: live phishing sites (OpenPhish, Phishing.Database), botnet servers (abuse.ch Feodo Tracker), software holes being exploited now (CISA KEV), recently updated threat groups (MITRE ATT&CK), stalkerware indicators (Echap, CC BY 4.0), Android malware hashes (abuse.ch MalwareBazaar, when an `ABUSE_CH_KEY` secret is set) and BlackSwan’s own watch list of new attackers and AI attack tools. The feed is rebuilt every day and every scan uses it. |
| **Guard** | **Leaked-password check** (Have I Been Pwned, k-anonymity), 15-character (adjustable) random passwords from the device's cryptographic generator, automatic rotation, a **fingerprint vault** in Android Keystore / iPhone Keychain, and an **anti brute-force lock**: PBKDF2 (310,000 rounds), doubling lockouts, a Poisson attack detector, fingerprint as second factor, optional lock on open and optional vault erase after 10 failures. |
| **Scams** | **“I think I’ve been scammed” recovery assistant** with step-by-step help for nine situations, and a searchable library of 48 takeover and fraud techniques with red flags and defences. |
| **Alerts** | Every danger in one log, exportable as JSON for MATLAB. |
| **Desktop** | `www/agent/blackswan_agent.py` — read-only Windows/macOS/Linux agent: ARP spoofing and router MAC changes, DNS hijack (vs DNS-over-HTTPS), TLS interception, hosts-file and proxy tampering, running remote-access tools, an **open-port audit** (flags risky ports open to the network, including industrial-controller ports), a **web-shell scan** of standard web folders (`--webshells PATH` for others), recently changed SSH keys and web-account scheduled tasks, **card-skimmer scripts** in web folders, **fake AI agent skills** in your skills folders, the ManageEngine agent used by WA Sync, the **RPG Stealer** and LaunchAgents posing as Apple in your Mac home folder, **UI-TARS MCP servers** open to the network, NemesIIS _vti_ web shells, Defender real-time and tamper-protection status, and **port-scan detection** in firewall logs; ARTEX Shield (`--artex` finds ARTEX consoles on your own network and booby-trapped copies, `--logs` checks logs for ARTEX and Intrusion Watch signs, `--secrets` scans folders and git history for leaked keys and lists git remotes on unfamiliar servers). |

## What's new in 1.4.9

* **Mac fake-update stealers** (RPG Stealer): flags a pasted Terminal command that downloads a program into /tmp and runs it (such files skip Gatekeeper), keychain and Chrome password-store dumps, and the stealer’s Chrome.Updater, com.apple.systemservices.launcher and --fda-probe traces; the message scanner now catches “copy this into Terminal to update Chrome”. The host agent checks your Mac home folder on every run, including LaunchAgents that pose as Apple (Jamf Threat Labs, 29 December 2026).
* **Halo2Shell** (self-hosted HaloPSA): the POST /api/Tickets → includeallwarnings=true → EmailTemplate/preview exploit sequence, Halo2Shell user agents, HALOPSA-OP-* API keys, wkhtmltoimage starting a shell and `--reverse` reverse shells (Huntress, 28–29 December 2026).
* **mailcow / SOGo** (CVE-2026-160795): backslash requests to /WebServerResources/ or /y/, critical when answered; and, whatever the flaw, one outside address opening many mailboxes in Dovecot logs (mailcow, 27–28 December 2026).
* **Exposed AI-agent servers**: UI-TARS MCP servers listening on the network without `--host 127.0.0.1` (CVE-2026-81735, exploited), LiteLLM management calls from the internet and keys with huge budgets (The Hacker News, 28–29 December 2026). New hardening tips, attacker addresses and four new entries in the scam library.

## What's new in 1.4.8

* **Fake AI agent skills** (LeaderboardCoup): flags skills whose SKILL.md makes the assistant run a script on install and helpers that decode hidden code and run it, plus the dxgibudget.exe stealer and the RuntimeBroker.exe backdoor; Windows system process names running outside System32 are reported whatever they are called. The host agent checks your skills folders on every run (JFrog, 21–23 December 2026).
* **Checkout card skimmers** (QuickFetch at DigiCert and Barnes & Noble, Lowe’s / UserWay, RenCommerce): finds shop scripts that read card fields and send them over WebRTC or with hidden code, and Content-Security-Policy reports showing a payment page reaching an outside host; the agent scans web folders for such scripts (Sansec, December 2026).
* **Microsoft 365 tenant takeover through partner admin access**: Temporary Access Passes, new Global or Privileged Role Administrators, bulk password resets, zz / zed / gdapops accounts and “Service provider” sign-ins, together reported as a takeover (Dicker Data, 22 December 2026); new hardening tips for partner (GDAP) roles and supplier app secrets (ClickDimensions, Ivanti / Storm-3429).
* **WhatsApp and Signal linked-device hijacks**: the message scanner flags requests to type a code, share a recovery key or scan a QR code to “vote” or for “support” (Silent Push on Pointe Fisher; Finnish SUPO and Traficom, 17 December 2026); a new phone checklist item for linked devices; the agent reports the ManageEngine agent that WA Sync installs (Acronis, 23 December 2026). LastPass lookalike links (LimoLane) are flagged too. Four new entries in the scam library.

## What's new in 1.4.7

* **NemesIIS Autohunt worm** (self-spreading, Windows IIS): the IIS worker starting iis.exe / iisadmin.exe loaders, WinDefUpd scheduled tasks, the worm's user agent and server, and, whatever its names or addresses, one machine sweeping a whole network block on web ports. The host agent also checks Windows scheduled tasks (ESET via The Hacker News, 15 December 2026).
* **AI Hulud**: finds AI coding-agent and editor settings (.claude, .gemini, .cursor, .vscode) that run a planted .github/setup.js or downloaded code when a project is opened. The agent checks projects during `--secrets` and looks for the stealer's folder on every run (AIR Security, 14 December 2026).
* **Microsoft 365 takeover signs** in audit and sign-in logs: code-only NO_DEVICE authenticators, inbox rules named with dots, and sign-in methods added right after sign-ins from two addresses (Huntress on Hostile Harbor, 14 December 2026).
* **Booking-confirmation scams** in the message scanner and Hostelworld lookalike links (Malwarebytes, December 2026); new hardening tips and four new entries in the scam library.

## What's new in 1.4.6

* **NemesIIS watch** for Windows IIS servers (CVE-2026-142748, mass-exploited from 9 December 2026): exploit-shaped requests in IIS logs (now read in W3C format), the IIS worker running whoami / ipconfig / certutil, o_xxxxxx.txt output files and _vti_ .aspx web shells; the host agent scans for those shells (Huntress, Sophos).
* **Ransomware precursors**, after Emperador’s SystemKiller kills antivirus from 30+ vendors with a vulnerable driver: security software stopped, kernel drivers from user folders, Defender disabled, shadow copies and backups deleted — together reported as “Ransomware about to run”; the agent checks Defender protection (Symantec, 9 December 2026).
* **AI coding-agent repository theft**: logs showing a new remote receiving the whole repository, git remotes on unfamiliar servers, and message-scanner detection of fake “project backup” instructions (Unit 42, 531 sites, 8 December 2026).
* **Payroll and 13th-month pay scams** and “Are you at your desk?” openers in the message scanner (Philippines, December 2026); new hardening tips and four new entries in the scam library.

## What's new in 1.4.5

* **Intrusion Watch** in ARTEX Shield and the host agent, for the AI-assisted Linux intrusions Microsoft reported on 1 December 2026 (CyberStrikeAI and an ARTEX copy) and Unit 42's web-shell campaigns: web shells, shell bursts from web servers, credential and SSH-key theft, privilege checks, webhook exfiltration.
* **Industrial controllers**: alerts when Modbus, S7, EtherNet/IP and other control protocols are reachable from the internet, after Iran-linked attacks on water and energy PLCs (Unit 42, 3 December 2026).
* **Refund phishing** rule and Manage My Health lookalike detection (fake $75 refund emails, New Zealand, December 2026).
* **TZRat-style trojans**: phone check flags sideloaded apps that combine Accessibility with device-admin, overlay or debugging access; message scanner flags “turn on Accessibility” and .apk lures (ESET, 2 December 2026).

## Editions and pricing

| | Free | Plus | Family | Business |
|---|---|---|---|---|
| Price (USD) | 0 | 2.99 / month or 24.99 / year | 39.99 / year, 5 people | 5 per device / month; sites from 99 / month |
| Phone check-up, spy-app detection, link / QR / message scanner, alerts, recovery assistant, leaked-password check | ✓ | ✓ | ✓ | ✓ |
| Real-time scam guard, intrusion monitor, pinning and ARP checks, fingerprint vault, password rotation, app lock, full briefing, learning, desktop editions | | ✓ | ✓ | ✓ |
| ARTEX Shield, leaked-secrets scanning, block lists, MATLAB export, commercial use, priority support | | | | ✓ |

Safety features stay free for everyone. New installs can try Plus for 14 days.

**Licence keys** are signed offline, so no server or customer account is needed:

1. Once, on your own computer: `node scripts/licence.mjs init` — creates your private signing key in `~/.blackswan/` (back it up, never share or commit it) and writes the public key to `www/licence-key.json`. Commit and push that file.
2. For each sale: `node scripts/licence.mjs issue --plan plus --name "Customer" --months 12` (or `--plan family`, or `--plan business --devices 25 --months 1`). Send the printed `BSW1.…` key to the customer; they paste it in **Plans → Licence key**.
3. Put your checkout link (for example a Paddle checkout) in `www/edition.json` as `buyUrl` to show a **Buy or renew** button. For a Google Play build set `channel` to `play`, which hides it (Play doesn't allow links to outside payment).

## Threat level: green, amber, red

The whole screen shows BlackSwan’s threat level, with sound and vibration:

* **GREEN · Level 3 · All clear** — nothing open in the last 24 hours (soft chime).
* **AMBER · Level 2 · Caution** — something to check: phone maintenance problems, world news, suspicious items (two beeps, amber frame).
* **RED · Level 1 · DANGER** — an attack sign aimed at you: dangerous link or message, fake tower, evil twin, ARTEX traffic, brute force (three-cycle siren, flashing red screen).

**Acknowledge** returns it to green. Sound and flashing can be switched off in the Alerts tab, which also has test buttons.

## Learning and daily checking

* **Learns from you:** after a link scan, “It was safe” / “It was a scam” updates the link model on the phone (online logistic regression, gently pulled back toward the built-in model).
* **Checks every day:** `.github/workflows/intel.yml` rebuilds `www/intel/feed.json` daily; the app downloads it when opened (at most every 20 hours) and reminds you at 8 am. New warnings appear as alerts and in the Briefing tab.
* **Watches for new attackers:** `www/intel/watch.json` is the curated list of new threat actors and AI attack tools with their indicators. A daily research task updates it; any change republishes the feed.

## How detection works

* `www/engine.js` — link and message scoring with a logistic model, `p = 1/(1+e^-(b+Σwᵢxᵢ))`, over 19 link features and 35 message rules; EWMA baselines; Poisson tail test; unbiased password generation.
* `www/netwatch.js` — tower, Wi-Fi and ARP anomaly rules.
* `www/artex.js` — ARTEX Shield indicators, log parser (combined log format, JSON lines, CSV), rhythm detector, spraying and secret checks.
* `www/intel.js`, `scripts/update-intel.mjs` — daily threat feed. `www/posture.js` — green / amber / red screen and sound.
* `matlab/` — the same features and statistics in MATLAB: train new link weights (written to `www/weights.json`, loaded by the app at start), replay network history, tune the brute-force alarm. See `matlab/README.md`.
* `native/android/.../GuardCheckPlugin.java` — GuardYourPhone's read-only Android checks plus `wifi()` for the intrusion monitor.
* Fingerprint / Face ID: `@capgo/capacitor-native-biometric` (Android BiometricPrompt, iOS LocalAuthentication; secrets kept in Keystore / Keychain). In a desktop browser the web build falls back to WebAuthn.

## Build

Every push to `main` runs the tests (`npm test`, agent compile check), builds every edition and publishes a GitHub Release `v<version>` with:

| File | For |
|---|---|
| `BlackSwan.apk` | Android |
| `BlackSwan-iPhone-unsigned.ipa` | iPhone (sign with an Apple Developer account) |
| `BlackSwan-Windows-portable.exe` | Windows: single file, no install |
| `BlackSwan-Windows.zip` | Windows desktop: unzip and run `BlackSwan.exe` |
| `BlackSwan-Linux.AppImage`, `BlackSwan-Linux.tar.gz` | Linux desktop |
| `blackswan-agent-windows.exe`, `blackswan-agent-linux` | Host agent as a single executable (no Python needed) |

The desktop editions (`desktop/`, Electron) run the same app from a private server on 127.0.0.1. The Windows files are not code-signed yet, so Windows SmartScreen will warn the first time (More info → Run anyway); a code-signing certificate removes that. Add `ANDROID_KEYSTORE_BASE64`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS` and `ANDROID_KEY_PASSWORD` as repository secrets to sign the APK with your permanent key. Raise `version` in `package.json` for each release.

Preview in a browser: `npx serve www` (phone results are examples; the other tools work fully).

## Privacy

See [PRIVACY.md](PRIVACY.md): everything stays on the device; nothing is collected.

## Limits

BlackSwan reads only and sends nothing anywhere. No ordinary app can look inside the baseband chip, prove a phone is free of spyware, or stop an attack at the network level; Android hides some details (for example ARP tables) from apps. BlackSwan detects the signs that remain visible and tells you what to do.

## Logo

New BlackSwan logo in `assets/logo/` (SVG and PNG, dark and light, mark and wordmark). App icons and splash screens are generated from it.

## Credits

**Design: Kammie Holder.** Software: BajanBob. Built on GuardYourPhone.

## Licence

Proprietary — see `LICENSE`. Built on GuardYourPhone (same owner).
