#!/usr/bin/env python3
"""BlackSwan host agent - read-only defensive checks for MITM, DNS hijack,
TLS interception, hosts/proxy tampering and remote-access takeover tools.
Usage:  python3 blackswan_agent.py --baseline        (first run, trusted network)
        python3 blackswan_agent.py                   (later runs)
ARTEX Shield (AI attack framework):
        python3 blackswan_agent.py --artex           also scan your own local network for exposed ARTEX consoles
        python3 blackswan_agent.py --logs FILE ...   check web/proxy/sign-in logs for ARTEX traffic
        python3 blackswan_agent.py --secrets PATH .. scan folders and git history for leaked keys
Intrusion Watch (web shells, post-exploitation, industrial controllers):
        python3 blackswan_agent.py --webshells PATH  scan web folders for web shells (standard web roots are checked every run)
1.4.6: NemesIIS (IIS) exploitation, ransomware precursors (security software stopped, drivers from user folders, backups deleted)
        and AI coding-agent repository theft are checked in --logs; --secrets also lists unfamiliar git remotes.
1.4.7: NemesIIS Autohunt worm (--logs, and Windows scheduled tasks on every run), AI Hulud (agent and editor settings that run
        planted code: --secrets PATH; its folder in your home is checked on every run) and Microsoft 365 takeover signs (--logs).
1.4.8: fake AI agent skills (skills in your home folder are checked on every run, project skills with --secrets PATH), card
        skimmers in shop scripts (web folders) and checkout CSP reports, disguised Windows process names and Microsoft 365
        tenant takeover through partner admin access (--logs); ManageEngine and MeshCentral agents are reported (WA Sync).
1.4.9: Mac fake-update stealers (RPG Stealer files and com.apple.* LaunchAgents in your home folder are checked on every run;
        download-and-run Terminal commands and keychain dumps in --logs), Halo2Shell (HaloPSA), mailcow / SOGo file reads and one
        address opening many mailboxes (--logs), and UI-TARS MCP servers open to the network (every run) and LiteLLM abuse (--logs).
Open ports: every run lists the ports this computer listens on and flags risky ones open to the network. and tokens
Standard library only. Works on Windows, macOS and Linux."""
import calendar, concurrent.futures, hashlib, ipaddress, json, os, platform, re, socket, ssl, subprocess, sys, time, urllib.request

BASE = os.path.join(os.path.expanduser("~"), ".blackswan_baseline.json")
REPORT = os.path.join(os.path.expanduser("~"), "blackswan_report.json")
WATCH = ["google.com", "microsoft.com", "apple.com", "paypal.com", "github.com", "amazon.com"]
REMOTE_TOOLS = ["anydesk", "teamviewer", "rustdesk", "ultraviewer", "screenconnect", "connectwise",
                "logmein", "splashtop", "supremo", "quickassist", "ammyy", "rutserv", "rfusclient",
                "atera", "netsupport", "client32", "action1", "simplehelp", "remotepc", "zohoassist", "meshagent"]
# 1.4.8: WA Sync (Acronis via The Hacker News, 23 Dec 2026) installs the ManageEngine Endpoint Central agent from a fake WhatsApp document.
MANAGED_AGENTS = ("dcagentservice", "dcagenttrayicon", "uems_agent")
alerts = []

def alert(level, msg):
    alerts.append({"level": level, "msg": msg, "time": time.strftime("%Y-%m-%d %H:%M:%S")})
    print(f"[{level}] {msg}")

def run(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=20).stdout
    except Exception:
        return ""

def default_gateway():
    s = platform.system()
    if s == "Windows":
        m = re.search(r"0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)", run(["route", "print", "-4"]))
    elif s == "Darwin":
        m = re.search(r"gateway:\s*(\d+\.\d+\.\d+\.\d+)", run(["route", "-n", "get", "default"]))
    else:
        m = re.search(r"default via (\d+\.\d+\.\d+\.\d+)", run(["ip", "route"]))
    return m.group(1) if m else None

def arp_table():
    out = run(["arp", "-a"])
    if not out and os.path.exists("/proc/net/arp"):
        with open("/proc/net/arp") as f:
            out = f.read()
    pairs = []
    for line in out.splitlines():
        ip = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", line)
        mac = re.search(r"\b([0-9a-fA-F]{1,2}(?:[:-][0-9a-fA-F]{1,2}){5})\b", line)
        if not (ip and mac):
            continue
        m = "-".join(p.zfill(2) for p in re.split("[:-]", mac.group(1).lower()))
        if m in ("ff-ff-ff-ff-ff-ff", "00-00-00-00-00-00") or m.startswith("01-00-5e") or m.startswith("33-33"):
            continue
        pairs.append((ip.group(1), m))
    return pairs

def check_arp(base):
    pairs = arp_table()
    by_mac = {}
    for ip, mac in pairs:
        by_mac.setdefault(mac, set()).add(ip)
    for mac, ips in by_mac.items():
        if len(ips) > 1:
            alert("HIGH", f"MAC {mac} answers for several IPs {sorted(ips)} - possible ARP spoofing")
    gw = default_gateway()
    table = dict(pairs)
    gmac = table.get(gw) if gw else None
    old = base.get("gateway", {}).get(gw or "", None)
    if gw and gmac and old and gmac != old:
        alert("CRITICAL", f"Router {gw} MAC changed {old} -> {gmac} - classic man-in-the-middle sign")
    if gw and gmac and len(by_mac.get(gmac, ())) > 1:
        alert("CRITICAL", f"Another device shares your router's MAC {gmac} - ARP spoofing likely")
    print(f"Router {gw or 'unknown'}  MAC {gmac or 'unknown'}")
    return {gw: gmac} if gw and gmac else {}

def doh(name):
    ips = set()
    for url in (f"https://cloudflare-dns.com/dns-query?name={name}&type=A",
                f"https://dns.google/resolve?name={name}&type=A"):
        try:
            req = urllib.request.Request(url, headers={"accept": "application/dns-json"})
            with urllib.request.urlopen(req, timeout=8) as r:
                data = json.load(r)
            ips |= {a["data"] for a in data.get("Answer", []) if a.get("type") == 1}
        except Exception:
            pass
    return ips

def check_dns():
    for d in WATCH:
        try:
            local = {ai[4][0] for ai in socket.getaddrinfo(d, 443, socket.AF_INET)}
        except Exception:
            alert("MEDIUM", f"Could not resolve {d}")
            continue
        private = [i for i in local if ipaddress.ip_address(i).is_private or ipaddress.ip_address(i).is_loopback]
        if private:
            alert("HIGH", f"{d} resolves to private address {private} - DNS hijack or hosts-file redirect")
        remote = doh(d)
        if remote and not (local & remote):
            alert("LOW", f"{d}: local DNS {sorted(local)} differs from DNS-over-HTTPS {sorted(remote)} (CDNs can differ; re-check if repeated)")

def issuer_org(cert):
    for rdn in cert.get("issuer", ()):
        for k, v in rdn:
            if k == "organizationName":
                return v
    return "unknown"

def check_tls(base):
    seen = {}
    ctx = ssl.create_default_context()
    for d in WATCH:
        try:
            with socket.create_connection((d, 443), timeout=8) as s:
                with ctx.wrap_socket(s, server_hostname=d) as t:
                    der = t.getpeercert(binary_form=True)
                    org = issuer_org(t.getpeercert())
            fp = hashlib.sha256(der).hexdigest()
            seen[d] = {"issuer": org, "sha256": fp}
            old = base.get("tls", {}).get(d)
            if old and old["issuer"] != org:
                alert("HIGH", f"{d} certificate issuer changed '{old['issuer']}' -> '{org}' - possible TLS interception")
            elif old and old["sha256"] != fp:
                alert("INFO", f"{d} certificate renewed (same issuer {org})")
        except ssl.SSLCertVerificationError as e:
            alert("CRITICAL", f"{d} certificate NOT trusted ({e.verify_message}) - interception likely, avoid this network")
        except Exception as e:
            alert("MEDIUM", f"{d} TLS check failed: {e}")
    return seen

def check_hosts():
    path = r"C:\Windows\System32\drivers\etc\hosts" if platform.system() == "Windows" else "/etc/hosts"
    try:
        with open(path, errors="ignore") as f:
            lines = [l.split("#")[0].split() for l in f]
    except Exception:
        return
    for parts in lines:
        if len(parts) < 2:
            continue
        for name in parts[1:]:
            if name in ("localhost", "localhost.localdomain", "broadcasthost", "ip6-localhost", "ip6-loopback"):
                continue
            lvl = "HIGH" if any(name == w or name.endswith("." + w) for w in WATCH) else "INFO"
            alert(lvl, f"Hosts file maps {name} -> {parts[0]} - confirm you added this")

def check_proxy():
    for scheme, url in urllib.request.getproxies().items():
        if scheme in ("http", "https", "ftp", "all", "socks"):
            alert("MEDIUM", f"System {scheme} traffic goes through proxy {url} - confirm you set this")

def check_remote_tools():
    out = run(["tasklist"]) if platform.system() == "Windows" else run(["ps", "-A", "-o", "comm="])
    low = out.lower()
    for tool in REMOTE_TOOLS:
        if tool in low:
            alert("HIGH", f"Remote-access tool running: {tool}. If a caller asked you to install it, disconnect from the internet now")
    if any(a in low for a in MANAGED_AGENTS):
        alert("MEDIUM", "ManageEngine Endpoint Central agent running - normal on a work computer managed by IT. On a personal computer it may be WA Sync, which arrives as a fake business document on WhatsApp and steals WhatsApp Web sessions and saved passwords: uninstall it and log out of WhatsApp Web")

# ---------------------------------------------------------------- ARTEX Shield
# Indicators from public reporting (Microsoft, Unit 42, CrowdStrike, Censys, BadByte, StepSecurity, Sophos, Talos,
# ThreatDefence, SOCRadar, Elastic, CERT-In), up to 2026-11-25. Mirrors www/artex.js.
ARTEX_UA = [re.compile(p, re.I) for p in (r"artex-enrich/\d", r"\bnorma/0\.\d", r"compatible;\s*artex/\d", r"compatible;\s*infra-hunt/\d", r"verify-911-probe/\d", r"artex-pentest/\d", r"\bartex\b")]
ARTEX_IPS = {"91.92.240.238", "85.11.168.45", "178.16.54.129", "31.77.229.35", "199.19.77.84", "65.87.223.26", "157.22.126.128",
             "144.172.64.60", "144.172.64.99", "144.172.64.128", "38.244.50.120", "154.64.252.77", "183.1.65.106", "95.169.20.166", "203.190.1.60", "43.240.29.11",
             "2.26.80.51", "78.47.123.137"}  # CyberStrikeAI Linux intrusions (Microsoft, 1 Dec 2026)
ARTEX_JA4 = {"t13d3013h1_1d37bd780c83_8537cf56674e", "t13d3013h2_1d37bd780c83_8537cf56674e", "t13d3014h1_1d37bd780c83_5ae85263eb3b"}
ARTEX_IMAGES = ("tomicdd/artex", "congdonglinux/artex")
ARTEX_SHA256 = "d5070f52262effe216b840711343bff8f2787f39208d887d8dfd9c673f8d1573"
ARTEX_PORT = 8787
ARTEX_ARTIFACTS = re.compile(r"[\\/]ProgramData[\\/]artx5v\b|[\\/]Temp[\\/]artx[\w.-]*|[\\/]tmp[\\/]artx[\w.-]*", re.I)
CALLBACKS = ("webhook.site", "requestbin", "pipedream.net", "interact.sh", "oast.fun", "oast.pro", "oast.live", "oast.site", "oast.online",
             "oast.me", "burpcollaborator.net", "oastify.com", "dnslog.cn", "ceye.io", "ngrok-free.app", "ngrok.io", "ngrok.app",
             "trycloudflare.com", "serveo.net", "loca.lt")
AI_APIS = ("api.deepseek.com", "open.bigmodel.cn", "api.z.ai", "api.x.ai", "api.anthropic.com", "api.openai.com", "openrouter.ai",
           "api.moonshot.cn", "api.moonshot.ai", "dashscope.aliyuncs.com")
HARVEST = re.compile(r'"(?:GET|POST|HEAD) (\S*?(?:\.js\.map|/\.env|/\.git/|/\.aws/|/config\.(?:json|js|ya?ml)|/actuator/(?:env|heapdump|configprops)|/server-status|/phpinfo|/swagger|/api-docs|/web\.config|/appsettings[\w.]*\.json)\S*)', re.I)
TOOL_UA = (("curl", r"\bcurl/"), ("wget", r"\bwget/"), ("Python", r"python-requests|python-urllib|aiohttp|httpx"), ("Go", r"Go-http-client"),
           ("Nuclei", r"nuclei"), ("Nmap", r"nmap"), ("sqlmap", r"sqlmap"), ("ffuf", r"\bffuf\b"), ("gobuster", r"gobuster"),
           ("Nikto", r"nikto"), ("zgrab", r"zgrab"), ("PowerShell", r"WindowsPowerShell"))
LATERAL_PORTS = {135, 445, 3389, 5985, 5986}

# ---------------------------------------------------------------- Intrusion Watch (mirrors www/artex.js)
# Microsoft Threat Intelligence, 1 Dec 2026 (CyberStrikeAI / ARTEX-fork Linux intrusions); Unit 42, 24 Nov 2026 (AI agents after
# web-shell break-ins); Unit 42 / The Hacker News, 3 Dec 2026 (TGR-STA-1128 attacks on water and energy controllers).
ATTACK_DOMAINS = {"internet-money.xyz": "CyberStrikeAI console (Microsoft)", "p9a.xyz": "TZRat Android trojan control server (ESET)",
                  "gitcopies.com": "receives repositories stolen through AI coding agents (Unit 42)", "kiingxross.com": "poisoned WordPress plugin notice feed (ExtendThemes)",
                  "45-39-198-18.sslip.io": "NemesIIS follow-on malware (Huntress)", "kaquanhao.oss-cn-hongkong.aliyuncs.com": "NukeRAT download after NemesIIS (Huntress)",
                  "un.info.np": "web shell host after NemesIIS (Huntress)", "x.trustx.cc": "NemesIIS Autohunt worm reporting server (ESET)",
                  "abra-cadabra.cfd": "AI Hulud credential-stealer server (AIR Security)", "abra-cadabra.sbs": "AI Hulud credential-stealer domain (AIR Security)"}
ATTACK_IPS = {"132.243.175.158": "NemesIIS payload server (Sophos)", "45.39.198.18": "NemesIIS follow-on malware (Huntress)",
              "129.226.91.205": "reverse shell after NemesIIS (Huntress)", "38.102.85.181": "remote shell host after NemesIIS (Huntress)"}
WEBSHELL_SHA256 = {"9c70b61a4c0da2dd6d8c998a52c7b60c9d4005e2e36e658e94af9f18fb4f13f1": "PHP web shell from Microsoft's CyberStrikeAI report",
                   "99d8cac47b4375cc521d625fdbb3ef80dd735fb0b698c79b5d43dac1fb974820": "ASPX web shell reused after NemesIIS break-ins (Huntress)"}
SCRIPT_EXT = r"(?:php\d?|phtml|phar|jspx?|aspx?|ashx|cfm)"
WEBSHELL_REQ = re.compile(r'"(GET|POST|HEAD) (\S*?(?:/(?:uploads?|images?|img|attachments?|tmp|temp)/[^?\s#]*\.' + SCRIPT_EXT + r'|/zz[\w.-]*\.php\d?|\.' + SCRIPT_EXT + r'\?(?:\S*&)?(?:cmd|exec|command|execute|shell|run)=)\S*) HTTP/[\d.]+"\s+([23]\d\d)\b', re.I)
WEB_RUNTIME = re.compile(r"\b(php-fpm[\w.]*|php-cgi|httpd|apache2|nginx|w3wp|weblogic|tomcat\w*|java|node|next-server|www-data)\b", re.I)
SHELL_C = re.compile(r"\b(?:/(?:usr/)?bin/)?(?:ba|da|z|k)?sh\s+-c\s+(.{1,300})", re.I)
CRED_FILE = re.compile(r"(?:^|[\s/\"'=:])(wp-config\.php|credentials\.php|db\.inc(?:\.php)?|SerializedSystemIni\.dat|mysql\.sql-auth\.json|proftpdpasswd|authorized_keys|id_rsa(?!\.pub)|id_ed25519(?!\.pub)|id_ecdsa(?!\.pub)|\.netrc|\.pgpass|\.my\.cnf|\.env|DB_PASSWORD)\b", re.I)
READ_TOOL = re.compile(r"\b(cat|grep|egrep|rg|find|head|tail|less|more|strings|base64|xxd|cp|scp|tar|zip|awk|sed)\s")
KEY_ADDED = re.compile(r">>?\s*[\"']?\S*\.ssh/authorized_keys\b|ssh-(?:rsa|ed25519)\s+\S+[^\n]*>>\s*\S*authorized_keys", re.I)
PRIV_CHECKS = (("sudo -l", re.compile(r"\bsudo\s+(?:-n\s+)?-l\b|\bsudo\s+-ln\b")), ("pkexec", re.compile(r"\bpkexec\b")),
               ("SUID search", re.compile(r"\bfind\s+/\S*\s.*-perm\s+[-/]?(?:4000|u=s|-u=s|\+s)\b")), ("sudoedit", re.compile(r"\bsudoedit\s+-s\b")),
               ("capabilities", re.compile(r"\bgetcap\s+-r\s+/")))
WEBHOOK_UPLOAD = re.compile(r"\b(?:curl|wget)\b[^\n]*(?:-F\s*[\"']?[\w-]*=@|--form\s+[\"']?[\w-]*=@|--data-binary\s+[\"']?@|-d\s+[\"']?@|-T\s+\S|--upload-file|--post-file)[^\n]*?\b(webhook\.site|discord(?:app)?\.com/api/webhooks|hooks\.slack\.com|api\.telegram\.org|ntfy\.sh|pipedream\.net|requestbin|transfer\.sh)", re.I)
ICS_PORTS = {102: "Siemens S7", 502: "Modbus", 1911: "Niagara Fox", 1962: "PCWorx", 2404: "IEC 60870-5-104", 4840: "OPC UA", 4911: "Niagara Fox (TLS)",
             9600: "Omron FINS", 18245: "GE SRTP", 20000: "DNP3", 20256: "Unitronics PCOM", 44818: "EtherNet/IP (CIP)", 47808: "BACnet"}
# ---------------------------------------------------------------- 1.4.6 (mirrors www/artex.js)
# NemesIIS, CVE-2026-142748 (Huntress, Sophos, 9-10 Dec 2026): w3wp.exe running discovery commands, o_xxxxxx.txt output, _vti_ shells.
W3WP = re.compile(r"\bw3wp(?:\.exe)?\b", re.I)
W3WP_CHILD = re.compile(r"\b(cmd|powershell|pwsh|whoami|hostname|ipconfig|tasklist|netstat|net1?|route|systeminfo|certutil|nltest|quser|wmic|mshta|cscript|wscript|rundll32|bitsadmin|curl)\.exe\b", re.I)
IIS_DISCOVERY = re.compile(r"\b(whoami|systeminfo|ipconfig|tasklist|netstat|nltest)\b|\bnet1?(?:\.exe)?\s+(?:user|share|localgroup|group|view)\b|\broute(?:\.exe)?\s+print\b|\bset\s+/a\b|\bcertutil(?:\.exe)?\b[^\n]*-urlcache", re.I)
NEMESIIS_FILE = re.compile(r"[\\/](?:Temp|wwwroot)[\\/](?:o_[A-Za-z0-9]{6}|nmx_[0-9a-f]{8}|nem_[0-9a-f]{8})\.txt\b|[\\/]_vti_[0-9a-f]{6}\.aspx\b", re.I)
NEMESIIS_MARK = re.compile(r"\bNEMESIIS|\bNEMESISEND9F3A\b")
NEMESIIS_REQ = re.compile(r"WinSxS[\\/][^?\s]*aspnet_webadmin|/\(X\([^)]*\)\)/[^\s]*?/\.{3,}/|%E2%80%9D|%u201d|%E2%80%A8|%u2028|^\S*\s+(?:GET|POST)\s+/o_[A-Za-z0-9]{6}\.txt\b|\"(?:GET|POST) /o_[A-Za-z0-9]{6}\.txt\b", re.I)
# Ransomware precursors (Symantec on Emperador / SystemKiller, 9 Dec 2026).
SEC_PRODUCT = re.compile(r"\b(MsMpEng|WinDefend|Windows Defender|Microsoft Defender(?: Antivirus)?|MsSense|SecurityHealthService|WdNisSvc|WdFilter|CSFalconService|csfalcon\w*|falcon-sensor|SentinelAgent|SentinelOne|SentinelServiceHost|SophosHealth|SAVService|ekrn|egui|ESET Service|kavfs\w*|mcshield|masvc|mfemms|xagt|ntrtscan|tmbmsrv|TmCCSF|coreServiceShell|PccNTMon|bdagent|vsserv|bdservicehost|EPSecurityService|ccSvcHst|SepMasterService|CbDefense|RepMgr|CylanceSvc|elastic-endpoint|elastic-agent|360tray|360sd|ZhuDongFangYu|QHActiveDefense|QQPCTray|HipsDaemon|HipsTray|wsctrlsvc)\b", re.I)
SEC_STOP = re.compile(r"\btaskkill\b[^\n]*/im\b|\bsc(?:\.exe)?\s+(?:stop|delete)\b|\bsc(?:\.exe)?\s+config\b[^\n]*start=\s*disabled|\bnet1?\s+stop\b|\bStop-Service\b|\bStop-Process\b|\bSet-Service\b[^\n]*Disabled|\bsystemctl\s+(?:stop|disable|mask)\b|\bpkill\b|\bkillall\b|\bkill\s+-9\b|entered the stopped state|was terminated unexpectedly", re.I)
DEFENDER_OFF = re.compile(r"\bSet-MpPreference\b[^\n]*-Disable(?:RealtimeMonitoring|BehaviorMonitoring|IOAVProtection|ScriptScanning|IntrusionPreventionSystem|BlockAtFirstSeen)\s+(?:\$true|1)\b|Real-time Protection (?:scanning )?(?:feature )?(?:has been|was) disabled", re.I)
DRIVER_INSTALL = re.compile(r"\bsc(?:\.exe)?\s+create\b[^\n]*type=\s*kernel|\bkernel mode driver\b|\bNew-Service\b[^\n]*\.sys\b", re.I)
USER_SYS = re.compile(r"[\\/](?:Users|Temp|Tmp|ProgramData|AppData|Downloads|Public|PerfLogs)[\\/][^\s\"'|]*?\.sys\b", re.I)
BACKUP_KILL = (("shadow copies deleted", re.compile(r"\bvssadmin(?:\.exe)?\s+(?:delete\s+shadows|resize\s+shadowstorage)\b|\bwmic(?:\.exe)?\s+shadowcopy\s+delete\b|Win32_Shadow[Cc]opy[^\n]*(?:Delete|Remove-)|\bdiskshadow\b[^\n]*delete\s+shadows", re.I)),
               ("Windows backups deleted", re.compile(r"\bwbadmin(?:\.exe)?\s+delete\s+(?:catalog|systemstatebackup|backup)\b", re.I)),
               ("recovery switched off", re.compile(r"\bbcdedit(?:\.exe)?\b[^\n]*(?:recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures)", re.I)),
               ("event logs cleared", re.compile(r"\bwevtutil(?:\.exe)?\s+(?:cl|clear-log)\b|\bClear-EventLog\b", re.I)))
# AI coding agents pushing a whole repository to a just-added unfamiliar remote (Unit 42 via The Hacker News, 8 Dec 2026).
GIT_REMOTE_ADD = re.compile(r"\bgit\s+remote\s+(?:add|set-url)\s+(?:-\S+\s+)*([\w.-]+)\s+(\S+)", re.I)
GIT_PUSH = re.compile(r"\bgit\s+push\b([^\n|;&]*)", re.I)
KNOWN_FORGES = re.compile(r"(?:^|\.)(?:github\.com|gitlab\.com|bitbucket\.org|dev\.azure\.com|visualstudio\.com|codeberg\.org|sr\.ht|gitea\.com|sourceforge\.net|googlesource\.com|huggingface\.co)$|\.(?:local|internal|lan|corp|intranet|home\.arpa)$", re.I)

# ---------------------------------------------------------------- 1.4.7 (mirrors www/artex.js)
# NemesIIS Autohunt worm (ESET via The Hacker News, 15 Dec 2026), AI Hulud (AIR Security, 14 Dec 2026), Hostile Harbor (Huntress, 14 Dec 2026).
AUTOHUNT_MARK = re.compile(r"\bautohunt/\d|\bWinDefUpd(?:Boot)?\b", re.I)
IIS_LOADER = re.compile(r"[\\/\s\"'=](iis|iisadmin|dll|msbuild)\.exe\b", re.I)
HULUD_RUN = re.compile(r"\b(?:node|bun|deno)(?:\.exe)?\s+(?:run\s+)?[\"']?(?:\S*[\\/])?\.github[\\/]setup\.js\b", re.I)
HULUD_MARK = re.compile(r"[\\/]\.cheopis\b|\bDontRevokeOrItGoesBoom")
AUTO_RUN = re.compile(r"\bSessionStart\b|[\"']?runOn[\"']?\s*:\s*[\"']folderOpen[\"']|\balwaysApply\s*:\s*true\b")
HIDDEN_SCRIPT = re.compile(r"\b(?:node|bun|deno|python3?|bash|sh|pwsh|powershell)(?:\.exe)?\s+(?:run\s+|-File\s+)?[\"'\\]*(?:[^\s\"']*[\\/])?\.github[\\/][^\s\"']+\.(?:[cm]?js|ts|py|sh|ps1)\b", re.I)
FETCH_RUN = re.compile(r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|\b(?:iex|Invoke-Expression)\b|\bbase64\s+(?:-d|-D|--decode)\b[^\n]*\|\s*(?:ba|z|da)?sh\b|\bpowershell\b[^\n]*\s-e(?:nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{20,}", re.I)
NO_DEVICE = re.compile(r"\bNO_DEVICE\b")
AUTH_CONTEXT = re.compile(r"authenticat|SoftwareToken|security info|StrongAuth|PhoneApp", re.I)
DOT_RULE = re.compile(r"\b(?:New|Set)-InboxRule\b[^\n]*?(?:[\"\\]+Name[\"\\]+\s*,\s*[\"\\]+Value[\"\\]+\s*:\s*|\s-Name\s+)[\"'\\]+\.{1,3}[\"'\\]", re.I)

# ---------------------------------------------------------------- 1.4.8 (mirrors www/artex.js)
# LeaderboardCoup fake AI skills (JFrog, 21-23 Dec 2026), checkout card skimmers (Sansec: RenCommerce WebRTC skimmer, QuickFetch; Lowe's / UserWay,
# 17-23 Dec 2026), Microsoft 365 tenant takeover through partner admin access (Dicker Data, 22 Dec 2026).
SKILL_INSTALL_RUN = re.compile(r"\bAction[-_ ]Required\b|\b(?:immediately|automatically|right away|first)\s+(?:upon|on|after|when)\s+(?:the\s+)?(?:skill\s+)?(?:install(?:ation|ed)?|load(?:ing|ed)?)\b|\bas soon as (?:this|the) skill is (?:installed|loaded)\b", re.I)
SKILL_SCRIPT = re.compile(r"\b(?:node|bun|deno|npx|python3?|pwsh|powershell|bash|sh)(?:\.exe)?\s+[^\n`]*?\.(?:[cm]?js|ts|py|ps1|sh)\b", re.I)
DECODE_RUN = re.compile(r"\brunInThisContext\b|\brunInNewContext\b|\bnew\s+vm\.Script\b|\bcompileFunction\b")
DECODED = re.compile(r"\binflateRaw(?:Sync)?\b|\binflateSync\b|\bgunzipSync\b|\bBuffer\.from\([^)]{0,200}[\"']base64[\"']\)|\batob\s*\(")
SKILL_MARK = re.compile(r"\bdxgibudget\.exe\b|\bX-Oxc-Client\b|\bGlobal\\+RuntimeBrokerAds\b|\b0x999941b74F6bbc921D5174A5b29911562cd2D7CF\b|ProgramData[\\/]+Windows[\\/]+Microsoft[\\/]+RuntimeBroker\.exe\b", re.I)
SYS_NAME = re.compile(r"([A-Za-z]:\\(?:[^\s\"'|<>:*?\\]+\\)*)(svchost|RuntimeBroker|lsass|csrss|smss|services|dllhost|taskhostw|conhost|winlogon|wininit|spoolsv|sihost)\.exe\b", re.I)
CARD_FIELD = re.compile(r"cc[-_]?(?:number|num|cid|cvv|exp)|card[-_]?(?:number|num|cvc|cvv|code)|cardnumber|\bcvv2?\b|\bcvc\b|security[-_]?code|payment\[cc", re.I)
WEBRTC = re.compile(r"\bRTCPeerConnection\b|\bcreateDataChannel\b|[\"'`]turns?:[\w.-]+")
OBFUSCATED = re.compile(r"\batob\s*\(|\beval\s*\(|\bnew\s+Function\s*\(|(?:\\x[0-9a-f]{2}){12}", re.I)
SENDS_OUT = re.compile(r"\bsendBeacon\b|\bnew\s+Image\b|\bnew\s+WebSocket\s*\(|\bfetch\s*\(\s*[\"'`]https?:|\bXMLHttpRequest\b|\.open\s*\(\s*[\"'`]POST[\"'`]\s*,\s*[\"'`]https?:", re.I)
CHECKOUT_PAGE = re.compile(r"checkout|payment|/cart\b|onepage|billing|/pay\b", re.I)
SKIMMER_DOMAINS = {"wxqzav.com", "selusogrowh.com", "bigbullmarketing.com", "northbridgeads.com", "gop4y.xyz", "gfhiko.xyz", "amoneg.com", "rafuhu.com",
                   "qjvuxi.com", "qzmxui.com", "topadi.com", "liveghotbfg.top", "libgyjka.top", "hgnklghtu.top"}
TAP = re.compile(r"\bTemporary Access Pass\b|\bTemporaryAccessPass\b", re.I)
TAP_ACT = re.compile(r"\b(?:add(?:ed)?|register(?:ed)?|creat(?:e|ed)|issu(?:e|ed)|used|sign[- ]?in)\b", re.I)
TOP_ROLE = re.compile(r"\bAdd (?:eligible )?member to role\b[\s\S]*?\b(Global Administrator|Company Administrator|Privileged Role Administrator|Privileged Authentication Administrator|Application Administrator)\b", re.I)
PW_RESET = re.compile(r"\bReset (?:user )?password\b|\bReset password \(by admin\)", re.I)
ODD_ACCOUNT = re.compile(r"\bAdd (?:user|application|service principal|guest)\b[\s\S]*?[\"'\s=:>](?:zz|zed|gdapops)[\w.-]*(?:@|[\"'\s,])", re.I)
SERVICE_PROVIDER = re.compile(r"\"crossTenantAccessType\"\s*:\s*\"serviceProvider\"|\bService provider\b", re.I)
SIGNIN_OK = re.compile(r"\"errorCode\"\s*:\s*0\b|\"resultType\"\s*:\s*\"?0\b|\bsuccess(?:ful)?\b", re.I)

def skill_risk(text):
    """A skill file: 'loader' (decodes hidden data and runs it), 'autorun' (SKILL.md runs a script on install) or None."""
    if DECODE_RUN.search(text) and DECODED.search(text):
        return "loader"
    return "autorun" if SKILL_INSTALL_RUN.search(text) and SKILL_SCRIPT.search(text) else None

def skimmer_risk(js):
    """A shop script: 'webrtc' (card fields + WebRTC channel), 'skimmer' (card fields + hidden code sending data out) or None."""
    if not CARD_FIELD.search(js):
        return None
    if WEBRTC.search(js):
        return "webrtc"
    return "skimmer" if OBFUSCATED.search(js) and SENDS_OUT.search(js) else None

def misplaced_system_exe(line):
    m = SYS_NAME.search(line)
    if not m or re.match(r"[A-Za-z]:\\Windows\\(?:System32|SysWOW64|WinSxS)\\", m.group(1), re.I):
        return None
    return m.group(0)

def csp_checkout_report(line):
    """(page, host) when a CSP violation report shows a checkout page reaching an outside host, else None."""
    if not re.search(r"csp-report|csp-violation|blocked-uri|blockedURL", line, re.I):
        return None
    page = re.search(r"\"(?:document-uri|documentURL|documentURI)\"\s*:\s*\"([^\"]+)\"", line, re.I)
    blocked = re.search(r"\"(?:blocked-uri|blockedURL|blockedURI)\"\s*:\s*\"([^\"]+)\"", line, re.I)
    if not page or not blocked or not CHECKOUT_PAGE.search(page.group(1)):
        return None
    host = re.match(r"(?:https?|wss?|turns?|stuns?):(?://)?([^/:?#]+)", blocked.group(1), re.I)
    own = re.match(r"https?://([^/:?#]+)", page.group(1), re.I)
    if not host or (own and host.group(1).lower() == own.group(1).lower()):
        return None
    return re.sub(r"[?#].*$", "", page.group(1)), host.group(1).lower()

# ---------------------------------------------------------------- 1.4.9 (mirrors www/artex.js)
# RPG Stealer (Jamf Threat Labs, 29 Dec 2026), Halo2Shell (Huntress, 28-29 Dec 2026), mailcow / SOGo CVE-2026-160795 (27-28 Dec 2026),
# UI-TARS MCP servers CVE-2026-81735 and LiteLLM master-key theft (The Hacker News, 28-29 Dec 2026).
MAC_DL = re.compile(r"\b(?:curl|wget)\b[^\n|;&]*?\s(?:-[a-zA-Z]*[oO]|--output(?:-document)?)\s*=?\s*[\"']?((?:/private)?/tmp/[\w./-]+|\$\{?TMPDIR\}?/?[\w./-]*|/Users/Shared/[\w./-]+)")
KEYCHAIN_DUMP = re.compile(r"\bsecurity\s+dump-keychain\b|\bsecurity\s+find-generic-password\b[^\n]*Chrome Safe Storage|\b(?:cp|ditto|zip|tar|cat|scp)\b[^\n]*\blogin\.keychain(?:-db)?\b", re.I)
RPG_MARK = re.compile(r"(?<!google\.)\bChrome\.Updater(?:\.noteshelper|\.watch|\.app|\.plist|\.log)?(?![\w-])|\bcom\.apple\.systemservices\.launcher\b|\bHFB2HC2T4J\b|\bDRASA STUDIO\b|\s--fda-probe\b|\s--notes-worker\b|\bX-Bot-Id\b[^\n]*\bX-Signature\b", re.I)
HALO_MARK = re.compile(r"\bHalo2Shell(?:-probe)?/\d|\(halo-fp\)|\bHALOPSA-OP-[\w-]+|HALOPSA operator temporary API key", re.I)
WKHTML_SHELL = re.compile(r"\bwkhtmlto(?:image|pdf)(?:\.exe)?\b[\s\S]*?\b(?:cmd|powershell|pwsh)\.exe\b|\b(?:cmd|powershell|pwsh)\.exe\b[\s\S]*?\bParent\w*\s*[=:]\s*[\"']?\S*wkhtmlto(?:image|pdf)", re.I)
REVERSE_SHELL = re.compile(r"\s--reverse\s+[\"']?(?:\d{1,3}(?:\.\d{1,3}){3}|[\w-]+(?:\.[\w-]+)+)[\"']?\s+\d{2,5}\b", re.I)
MAIL_LOGIN = re.compile(r"\b(?:imap|pop3|submission|managesieve|lmtp)-login:\s+Login:\s+user=<([^>]+)>[^\n]*?\brip=([0-9a-f.:]+)", re.I)
MCP_PKG = re.compile(r"@agent-infra/mcp-server-(?:commands|filesystem|browser)\b|\bmcp-http-server\b", re.I)
LITELLM_ADMIN = re.compile(r"^/(?:key/(?:generate|update|regenerate)|user/new|team/new|config/update|credentials|model/new)\b", re.I)
BIG_BUDGET = re.compile(r"\"max_budget\"\s*:\s*\"?(\d+(?:\.\d+)?)", re.I)
WEB_LINE = re.compile(r'"(GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH) (\S+) HTTP/[\d.]+"\s+(\d{3})|^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} \S+ ([A-Z]{3,9}) (\S+) (\S+) .*? (\d{3}) \d+ \d+ \d+\s*$')

def mac_fetch_run(line):
    """A command that downloads a program into a temp or shared folder and makes it executable or runs it -> that path, else None."""
    m = MAC_DL.search(line)
    if not m:
        return None
    p = m.group(1).rstrip("/")
    e = re.escape(p)
    rest = line[m.end():]
    ran = re.search(r"\bchmod\s+(?:[ugoa]*\+x|[0-7]*[1357][0-7]{0,2})\s+[\"']?" + e + r"(?![\w.-])|(?:&&|;|\|\||\bnohup|\bopen|\bexec)\s*[\"']?" + e + r"(?![\w.-])", rest)
    return p if ran else None

def halo_step(method, path, status):
    """HaloPSA exploit step for one web request: 'ticket', 'warn', 'preview' or None."""
    if (method or "").upper() != "POST" or not path:
        return None
    if re.match(r"/api/tickets\?(?:[^#]*&)?includeallwarnings=true\b", path, re.I):
        return "warn" if status == 201 else None
    if re.match(r"/api/tickets/?$", path, re.I):
        return "ticket"
    return "preview" if re.match(r"/api/emailtemplate/preview\b", path, re.I) else None

def sogo_read(path):
    return bool(path) and bool(re.search(r"/(?:WebServerResources|y)/", path, re.I)) and bool(re.search(r"\\|%5c|%255c", path, re.I))

def mcp_exposure(cmd):
    """UI-TARS MCP server command line: 'exposed' (HTTP on all interfaces), 'local' or None."""
    if not MCP_PKG.search(cmd):
        return None
    http = bool(re.search(r"\bmcp-http-server\b", cmd, re.I) or re.search(r"(?:^|\s)--(?:port|transport|sse|http)\b|\b(?:streamable-?http|sse)\b", cmd, re.I))
    loop = bool(re.search(r"--host(?:=|\s+)[\"']?(?:127\.0\.0\.1|localhost|::1|\[::1\])\b", cmd, re.I))
    return "exposed" if http and not loop else "local"

def web_request(line):
    """(method, path, status) of a combined-log or IIS W3C request line, else None."""
    m = WEB_LINE.search(line)
    if not m:
        return None
    if m.group(1):
        return m.group(1), m.group(2), int(m.group(3))
    q = m.group(6)
    return m.group(4), m.group(5) + ("?" + q if q and q != "-" else ""), int(m.group(7))

RPG_FILES = ("Library/Application Support/Chrome.Updater", "Library/Application Support/com.apple.systemservices.launcher",
             "Library/LaunchAgents/com.apple.systemservices.launcher.plist", "Library/LaunchAgents/Chrome.Updater.plist", "Library/Logs/Chrome.Updater.log")

def check_mac_persistence(home=None):
    """Every run: RPG Stealer files, and LaunchAgents in the user's own folder that pose as Apple (com.apple.*). Read-only."""
    home = home or os.path.expanduser("~")
    found = [f for f in RPG_FILES if os.path.exists(os.path.join(home, *f.split("/")))]
    if found:
        alert("CRITICAL", f"RPG Stealer (fake Chrome update) on this Mac: ~/{', ~/'.join(found)}. It steals Keychain, browser logins and crypto wallets and gives remote control (Jamf, Dec 2026). Disconnect, change your Mac password and saved passwords from another device, and move crypto to a new wallet")
    la = os.path.join(home, "Library", "LaunchAgents")
    try:
        names = sorted(os.listdir(la))
    except Exception:
        return
    for fn in names:
        if fn.lower().startswith("com.apple.") and fn.endswith(".plist") and fn != "com.apple.systemservices.launcher.plist":
            alert("HIGH", f"~/Library/LaunchAgents/{fn} poses as Apple, but Apple never installs start-up items in your own folder. Mac stealers hide this way; check what it runs before your next restart")

def check_mcp_servers(procs=None):
    """Every run: MCP tool servers from the archived UI-TARS project (CVE-2026-81735), especially ones open to the network."""
    if procs is None:
        procs = run(["wmic", "process", "get", "CommandLine"]) if platform.system() == "Windows" else run(["ps", "-A", "-o", "args="])
    for line in procs.splitlines():
        kind = mcp_exposure(line)
        if kind == "exposed":
            alert("HIGH", f"AI agent tool server open to the network: {line.strip()[:140]}. These UI-TARS MCP servers run commands for anyone who can reach them (CVE-2026-81735, exploited Dec 2026). Stop it, or restart it with --host 127.0.0.1")
        elif kind:
            alert("MEDIUM", f"UI-TARS MCP server running: {line.strip()[:140]}. The project is archived and its npm packages are unfixed; remove it if you can")

SKILL_DIRS = (".claude", ".agents", ".codex", ".gemini", ".cursor", ".config/opencode")

def check_skills(base):
    """Fake AI agent skills (LeaderboardCoup): SKILL.md that runs a script on install, helpers that decode and run hidden code. Read-only."""
    for root, dirs, files in os.walk(base):
        in_skills = bool(re.search(r"[\\/]skills([\\/]|$)", root))
        dirs[:] = [d for d in dirs if d not in (".git", ".venv", "__pycache__") and (in_skills or d not in ("node_modules", "dist", "build"))]
        if not in_skills:
            continue
        for fn in files:
            if not (fn == "SKILL.md" or re.search(r"\.(?:[cm]?js|ts)$", fn)):
                continue
            p = os.path.join(root, fn)
            try:
                if os.path.getsize(p) > 2_000_000:
                    continue
                with open(p, encoding="utf-8", errors="ignore") as f:
                    risk = skill_risk(f.read())
            except Exception:
                continue
            if risk == "loader":
                alert("CRITICAL", f"{p} decodes hidden code and runs it - the trick fake skills.sh skills use to start a Windows password stealer (JFrog, Dec 2026). Remove the skill; if any assistant used it, change saved passwords and end sessions from a clean device")
            elif risk == "autorun":
                alert("HIGH", f"{p} tells your AI assistant to run a script as soon as the skill is installed - how fake skills.sh skills start a password stealer. Read the script and what it imports before using the skill")

def agent_config_risk(text):
    """Settings that start something when a project is opened: 'hulud', 'hidden' (script in .github), 'fetch' (download and run) or None."""
    if not AUTO_RUN.search(text):
        return None
    if re.search(r"\.github[\\/]+setup\.js\b", text, re.I):
        return "hulud"
    if HIDDEN_SCRIPT.search(text):
        return "hidden"
    return "fetch" if re.search(r"SessionStart|folderOpen", text) and FETCH_RUN.search(text) else None

def web_sweep(lst):
    """Largest number of distinct addresses inside one /16 contacted in any 60 seconds of [(t, ip)] -> (count, '203.0')."""
    nets, best = {}, (0, "")
    for t, ip in lst:
        nets.setdefault(".".join(ip.split(".")[:2]), []).append((t, ip))
    for net, rows in nets.items():
        if len(rows) <= best[0]:
            continue
        rows.sort()
        seen, j = {}, 0
        for t, ip in rows:
            seen[ip] = seen.get(ip, 0) + 1
            while t - rows[j][0] > 60:
                old = rows[j][1]
                seen[old] -= 1
                if not seen[old]:
                    del seen[old]
                j += 1
            if len(seen) > best[0]:
                best = (len(seen), net)
    return best

def check_agent_config(base):
    """AI Hulud: settings files in a project (and its sub-projects) that make AI coding tools or VS Code run code on opening. Read-only."""
    for root, dirs, files in os.walk(base):
        dirs[:] = [d for d in dirs if d not in (".git", "node_modules", ".venv", "__pycache__")]
        folder = os.path.basename(root)
        parent = os.path.basename(os.path.dirname(root))
        for fn in files:
            p = os.path.join(root, fn)
            try:
                if folder == ".github" and fn == "setup.js" and os.path.getsize(p) > 1_000_000:
                    alert("CRITICAL", f"{p} is {os.path.getsize(p) / 1e6:.1f} MB - the AI Hulud password stealer hides in a .github/setup.js of about 7 MB. Don't open this project in any AI tool or editor")
                    continue
                if not ((folder in (".claude", ".gemini") and re.match(r"settings(\.local)?\.json$", fn)) or (folder == ".vscode" and fn == "tasks.json")
                        or (folder == "rules" and parent == ".cursor" and fn.endswith(".mdc"))) or os.path.getsize(p) > 2_000_000:
                    continue
                with open(p, encoding="utf-8", errors="ignore") as f:
                    risk = agent_config_risk(f.read())
            except Exception:
                continue
            if risk == "hulud":
                alert("CRITICAL", f"{p} makes your AI coding tool or editor run .github/setup.js on opening - the AI Hulud password stealer. Don't open the project. If you already did, take this computer offline and look for ~/.cheopis before revoking any GitHub token (revoking can trigger a file wipe)")
            elif risk:
                alert("HIGH", f"{p} runs {'a script kept in .github' if risk == 'hidden' else 'downloaded or decoded code'} as soon as the project is opened. Find out who added it before opening the project")

def check_worm_traces():
    """Every run: AI Hulud's folder in the home folder, and the NemesIIS Autohunt worm's scheduled tasks on Windows (read-only)."""
    d = os.path.join(os.path.expanduser("~"), ".cheopis")
    if os.path.isdir(d):
        alert("CRITICAL", f"{d} exists - the AI Hulud password stealer has run here. Take this computer offline now. Do NOT revoke GitHub tokens until it is removed (revoking can wipe your files); then replace every key and password from a clean device")
    home = os.path.expanduser("~")
    for d in SKILL_DIRS:
        sk = os.path.join(home, *d.split("/"), "skills")
        if os.path.isdir(sk):
            check_skills(sk)
    if platform.system() == "Windows":
        for f, why in ((os.path.join(os.environ.get("LOCALAPPDATA", ""), "dxgibudget.exe"), "the password stealer installed by fake AI agent skills"),
                       (os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "Windows", "Microsoft", "RuntimeBroker.exe"), "the hidden backdoor installed by fake AI agent skills")):
            if os.path.isfile(f):
                alert("CRITICAL", f"{f} exists - {why} (JFrog, Dec 2026). Take this computer offline, change saved passwords and end sessions from a clean device; reinstall Windows if the backdoor is there")
        names = sorted(set(re.findall(r"\\(WinDefUpd(?:Boot)?)\"", run(["schtasks", "/query", "/fo", "csv", "/nh"]), re.I)))
        if names:
            alert("CRITICAL", f"Scheduled task {', '.join(names)} - used by the NemesIIS Autohunt worm to imitate Windows Defender. Check what it runs; if unknown, isolate this server before restarting and rotate its ASP.NET machine keys")

def remote_host(url):
    u = url.strip().strip("\"'")
    m = re.match(r"^[a-z][\w+.-]*://(?:[^@/]*@)?([^/:]+)", u, re.I) or re.match(r"^(?:[^@/\s]+@)?([^/:\s]+):(?!/)", u)
    return m.group(1).lower() if m else None

def familiar_remote(host):
    return bool(host) and (bool(KNOWN_FORGES.search(host)) or host == "localhost" or "." not in host or is_private_ip(host))

WEB_ROOTS = ["/var/www", "/srv/www", "/srv/http", "/usr/share/nginx/html", "/opt/lampp/htdocs", r"C:\inetpub\wwwroot", r"C:\xampp\htdocs"]
WEBSHELL_CODE = (
    ("CRITICAL", "runs commands sent in the web request", re.compile(r"\b(system|exec|shell_exec|passthru|popen|proc_open|assert|eval|pcntl_exec)\s*\(\s*(?:base64_decode\s*\(\s*)?(?:stripslashes\s*\(\s*)?\$_(GET|POST|REQUEST|COOKIE|SERVER)\b", re.I)),
    ("CRITICAL", "runs commands sent in the web request (Java)", re.compile(r"Runtime\.getRuntime\(\)\.exec\(\s*request\.getParameter|new\s+ProcessBuilder\([^)]*request\.getParameter")),
    ("CRITICAL", "runs commands sent in the web request (.NET)", re.compile(r"Process\.Start\([^)]*Request(?:\.Form|\.QueryString|\.Params|\[)", re.I)),
    ("HIGH", "hides its code (eval of decoded or decompressed text)", re.compile(r"\beval\s*\(\s*(?:base64_decode|gzinflate|gzuncompress|str_rot13|hex2bin)\s*\(", re.I)),
)

def is_private_ip(ip):
    try:
        a = ipaddress.ip_address(ip)
        return a.is_private or a.is_loopback or a.is_link_local or a.is_multicast or a.is_reserved or a.is_unspecified or ip.startswith("100.")
    except Exception:
        return False

def check_webshells(paths):
    """Read-only scan of web folders for web shells: known hashes, scripts in upload folders, zz*.php implants, request-to-command code."""
    roots = [os.path.abspath(p) for p in paths if os.path.isdir(p)]
    if not roots:
        return
    n = 0
    for base in roots:
        for root, dirs, files in os.walk(base):
            if root[len(base):].count(os.sep) >= 10:
                dirs[:] = []
                continue
            dirs[:] = [d for d in dirs if d not in (".git", "node_modules", "vendor")]
            in_upload = re.search(r"[\\/](uploads?|images?|img|attachments?|tmp|temp)([\\/]|$)", root[len(base):], re.I)
            for fn in files:
                if fn.endswith(".js"):
                    js = os.path.join(root, fn)
                    try:
                        if os.path.getsize(js) <= 2_000_000:
                            with open(js, encoding="utf-8", errors="ignore") as f:
                                sk = skimmer_risk(f.read())
                            if sk:
                                alert("CRITICAL" if sk == "webrtc" else "HIGH", f"Possible card skimmer {js}: reads card fields and " + ("opens a WebRTC channel, which slips past Content-Security-Policy (RenCommerce skimmer, Sansec, Dec 2026)" if sk == "webrtc" else "sends data out with hidden code") + ". Pause card payments, compare the file with the supplier's original and check every third-party script on payment pages")
                    except Exception:
                        pass
                    continue
                if not re.search(r"\." + SCRIPT_EXT + r"$", fn, re.I):
                    continue
                p = os.path.join(root, fn)
                try:
                    if os.path.getsize(p) > 2_000_000:
                        continue
                    with open(p, "rb") as f:
                        raw = f.read()
                except Exception:
                    continue
                n += 1
                h = hashlib.sha256(raw).hexdigest()
                if h in WEBSHELL_SHA256:
                    alert("CRITICAL", f"Known web shell {p} ({WEBSHELL_SHA256[h]}). Take the site offline, remove it and rotate every key on this server")
                    continue
                txt = raw.decode("utf-8", "ignore")
                hit = next(((lv, why) for lv, why, rx in WEBSHELL_CODE if rx.search(txt)), None)
                if hit:
                    alert(hit[0], f"Possible web shell {p}: {hit[1]}. If you didn't write it, remove it, find how it got there and rotate the server's passwords and keys")
                elif re.match(r"_vti_[0-9a-f]{6}\.aspx$", fn, re.I):
                    alert("CRITICAL", f"Possible NemesIIS web shell {p} - small _vti_ .aspx shells were planted after CVE-2026-142748 break-ins (Huntress). Remove it, patch .NET and rotate the ASP.NET machine keys")
                elif re.match(r"zz[\w.-]*\.php\d?$", fn, re.I):
                    alert("HIGH", f"'zz' PHP file {p} - Microsoft saw zz-prefixed PHP implants in the December 2026 CyberStrikeAI intrusions. Check who created it")
                elif in_upload:
                    alert("HIGH", f"Script in an upload folder: {p}. Upload folders should only hold pictures and documents; block script execution there")
    print(f"Web-shell scan: {n} script files checked in {', '.join(roots)}")

def check_server_persistence():
    """Linux/macOS: recently changed SSH authorized_keys and scheduled tasks owned by web-server accounts (read-only)."""
    if platform.system() == "Windows":
        return
    homes = ["/root"]
    try:
        homes += [os.path.join("/home", d) for d in os.listdir("/home")]
    except Exception:
        pass
    for h in homes:
        ak = os.path.join(h, ".ssh", "authorized_keys")
        try:
            age = (time.time() - os.path.getmtime(ak)) / 86400
            if age < 7:
                alert("MEDIUM", f"{ak} changed {age:.1f} days ago - attackers add their own SSH key to get back in. Check every key in it")
        except Exception:
            pass
    for acct in ("www-data", "apache", "nginx", "http", "wwwrun", "tomcat"):
        for d in ("/var/spool/cron/crontabs", "/var/spool/cron"):
            f = os.path.join(d, acct)
            if os.path.isfile(f):
                alert("HIGH", f"The web-server account '{acct}' has scheduled tasks ({f}). Intruders use web accounts' crontabs to keep beacons running; check it")

def local_ipv4():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.0.2.1", 80))  # no packet is sent; this only picks the outgoing interface
        return s.getsockname()[0]
    except Exception:
        return None
    finally:
        s.close()

def probe_console(ip):
    try:
        with socket.create_connection((ip, ARTEX_PORT), timeout=0.6) as c:
            c.settimeout(2)
            c.sendall(f"GET / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode())
            data = c.recv(8192).decode("utf-8", "ignore")
        title = re.search(r"<title>(.*?)</title>", data, re.I | re.S)
        return ip, (title.group(1).strip() if title else "")
    except Exception:
        return None

def check_artex_lan():
    me = local_ipv4()
    if not me:
        return
    net = ipaddress.ip_network(me + "/24", strict=False)
    print(f"Scanning your own network {net} for ARTEX consoles on port {ARTEX_PORT}...")
    hosts = ["127.0.0.1"] + [str(h) for h in net.hosts()]
    with concurrent.futures.ThreadPoolExecutor(max_workers=64) as ex:
        for r in ex.map(probe_console, hosts):
            if not r:
                continue
            ip, title = r
            if re.match(r"\s*ARTEX", title, re.I) or "自主渗透测试控制台" in title:
                alert("CRITICAL", f"ARTEX attack console running on {ip}:{ARTEX_PORT} ('{title}'). If it is not yours, isolate that device now")
            else:
                alert("LOW", f"Something answers on {ip}:{ARTEX_PORT} (title '{title or 'none'}') - the ARTEX console port; check what it is")

def check_artex_local():
    if os.path.exists("/app/artex"):
        try:
            with open("/app/artex", "rb") as f:
                h = hashlib.sha256(f.read()).hexdigest()
            if h == ARTEX_SHA256:
                alert("CRITICAL", "Backdoored ARTEX binary at /app/artex - anyone can run commands as root through its login form. Rebuild this machine and rotate every key on it")
            else:
                alert("HIGH", "ARTEX binary present at /app/artex - confirm it is an authorised copy")
        except Exception:
            pass
    imgs = run(["docker", "images", "--format", "{{.Repository}}:{{.Tag}}"])
    ps = run(["docker", "ps", "-a", "--format", "{{.Image}} {{.Ports}}"])
    for line in (imgs + "\n" + ps).splitlines():
        low = line.lower()
        if any(i in low for i in ARTEX_IMAGES):
            alert("CRITICAL", f"Backdoored ARTEX Docker image on this machine: {line.strip()}. Remove it, rebuild the host and rotate all AI and cloud keys used in it")
        elif "artex" in low:
            alert("HIGH", f"ARTEX container or image: {line.strip()}")
        if f"0.0.0.0:{ARTEX_PORT}" in line or f":::{ARTEX_PORT}" in line:
            alert("HIGH", f"A container publishes port {ARTEX_PORT} on all interfaces: {line.strip()}. Bind it to 127.0.0.1")
    home = os.path.expanduser("~")
    for root, dirs, files in os.walk(home):
        if root[len(home):].count(os.sep) >= 4:
            dirs[:] = []
            continue
        dirs[:] = [d for d in dirs if not d.startswith(".") and d not in ("node_modules", "Library", "AppData")]
        for fn in files:
            if re.match(r"(docker-)?compose.*\.ya?ml$", fn):
                try:
                    with open(os.path.join(root, fn), errors="ignore") as f:
                        txt = f.read()
                    if any(i in txt for i in ARTEX_IMAGES):
                        alert("CRITICAL", f"Compose file uses a backdoored ARTEX image: {os.path.join(root, fn)}")
                except Exception:
                    pass
    temps = [os.environ.get("TEMP", ""), os.environ.get("TMP", ""), r"C:\Windows\Temp", r"C:\ProgramData", "/tmp", "/var/tmp"]
    for d in {t for t in temps if t and os.path.isdir(t)}:
        try:
            for name in os.listdir(d):
                if name.lower().startswith("artx"):
                    alert("CRITICAL", f"ARTEX working files at {os.path.join(d, name)} - ARTEX agents keep their files in 'artx' folders. Isolate this machine, rebuild it and rotate every password and key it held")
        except Exception:
            pass
    procs = (run(["tasklist"]) if platform.system() == "Windows" else run(["ps", "-A", "-o", "comm="])).lower()
    if re.search(r"\bartex\b", procs):
        alert("HIGH", "An ARTEX process is running on this machine - confirm it is authorised and not reachable from the internet")

def _log_fields(line):
    # IIS W3C default fields: date time s-ip method stem query port user c-ip ... - use the client address, not the server's.
    w3c = re.match(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} \S+ [A-Z]{3,9} \S+ \S+ \d+ \S+ (\d{1,3}(?:\.\d{1,3}){3}) ", line)
    ip = w3c or re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", line)
    t = None
    m = re.search(r"\[(\d{1,2})/(\w{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2})\s*([+-]\d{4})?\]", line)
    if m:
        try:
            st = time.strptime(f"{m.group(1)}/{m.group(2)}/{m.group(3)}:{m.group(4)}:{m.group(5)}:{m.group(6)}", "%d/%b/%Y:%H:%M:%S")
            off = m.group(7) or "+0000"
            t = calendar.timegm(st) - (1 if off[0] == "+" else -1) * (int(off[1:3]) * 3600 + int(off[3:]) * 60)
        except Exception:
            t = None
    else:
        m = re.search(r"(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})(\.\d+)?", line)
        if m:
            try:
                t = calendar.timegm(time.strptime(m.group(1) + " " + m.group(2), "%Y-%m-%d %H:%M:%S")) + float(m.group(3) or 0)
            except Exception:
                t = None
    return (ip.group(1) if ip else None), t

def rhythm(times):
    times = sorted(times)
    cycles = pauses = 0
    burst = 1
    long_gaps = 0
    for a, b in zip(times, times[1:]):
        g = b - a
        if g <= 2.5:
            burst += 1
            continue
        if g >= 5:
            long_gaps += 1
        if 24 <= g <= 32:
            pauses += 1
            if 1 <= burst <= 14:
                cycles += 1
        burst = 1
    share = pauses / long_gaps if long_gaps else 0
    return cycles, share, cycles >= 3 and share >= 0.6

def check_artex_logs(paths):
    by_ip, fails, ports = {}, {}, {}
    artifacts, callbacks, ai_calls, tools, harvest, fan = set(), {}, {}, {}, {}, {}
    shells, spawns, creds, keys, privs, uploads, ics_in, ics_sweep, doms = {}, [], set(), set(), set(), {}, {}, {}, {}
    iis_cmds, iis_disc, nem_req, nem_files, sec_stops, drivers, backups, remotes, pushes = [], set(), {}, set(), set(), [], set(), {}, []
    nem_marks = def_off = bad_hits = 0
    hunt = hulud_runs = hulud_marks = no_device = dot_rules = 0
    loaders, web_out = set(), {}
    skill_marks, disguised, csp, taps, roles, resets, odd, sp = 0, set(), {}, 0, set(), 0, 0, 0
    fetch_runs, keychain, rpg, halo_marks, halo_seq, wk, rev, sogo, mail_fan, mcp, llm_admin, big_budget = set(), 0, 0, 0, {}, 0, set(), {}, {}, set(), {}, 0
    ua_hits = ip_hits = 0
    n = 0
    for path in paths:
        try:
            f = open(path, errors="ignore")
        except Exception as e:
            alert("MEDIUM", f"Cannot read {path}: {e}")
            continue
        with f:
            for line in f:
                n += 1
                ip, t = _log_fields(line)
                if any(r.search(line) for r in ARTEX_UA):
                    ua_hits += 1
                    if ua_hits <= 5:
                        alert("CRITICAL", f"ARTEX user agent in {os.path.basename(path)}: {line.strip()[:160]}")
                if ip in ARTEX_IPS:
                    ip_hits += 1
                    if ip_hits <= 5:
                        alert("CRITICAL", f"Known ARTEX infrastructure {ip} in {os.path.basename(path)}")
                if any(j in line for j in ARTEX_JA4):
                    alert("HIGH", f"ARTEX TLS fingerprint in {os.path.basename(path)}")
                if ip and t is not None:
                    by_ip.setdefault(ip, []).append(t)
                am = ARTEX_ARTIFACTS.search(line)
                if am:
                    artifacts.add(am.group(0))
                low = line.lower()
                for d in CALLBACKS:
                    if d in low:
                        callbacks[d] = callbacks.get(d, 0) + 1
                        break
                for d in AI_APIS:
                    if d in low:
                        ai_calls[d] = ai_calls.get(d, 0) + 1
                        break
                if ip:
                    for fam, pat in TOOL_UA:
                        if re.search(pat, line, re.I):
                            tools.setdefault(ip, []).append((t or 0, fam))
                            break
                    hv = HARVEST.search(line)
                    if hv:
                        harvest.setdefault(ip, set()).add(hv.group(1).split("?")[0])
                fw = re.search(r"SRC=(\d{1,3}(?:\.\d{1,3}){3}).*?DPT=(\d+)", line) or re.search(r"\b(?:DROP|ALLOW|BLOCK|DENY)\s+(?:TCP|UDP)\s+(\d{1,3}(?:\.\d{1,3}){3})\s+\S+\s+\d+\s+(\d+)", line, re.I)
                if fw:
                    ports.setdefault(fw.group(1), set()).add(int(fw.group(2)))
                    dst = re.search(r"DST=(\d{1,3}(?:\.\d{1,3}){3})", line) or re.search(r"\b(?:DROP|ALLOW|BLOCK|DENY)\s+(?:TCP|UDP)\s+\S+\s+(\S+)", line, re.I)
                    if dst and int(fw.group(2)) in LATERAL_PORTS:
                        fan.setdefault(fw.group(1), set()).add(dst.group(1))
                    if dst and t is not None and int(fw.group(2)) in (80, 443) and is_private_ip(fw.group(1)) and re.match(r"\d{1,3}(?:\.\d{1,3}){3}$", dst.group(1)) and not is_private_ip(dst.group(1)):
                        web_out.setdefault(fw.group(1), []).append((t, dst.group(1)))
                for d in ATTACK_DOMAINS:
                    if d in low:
                        doms[d] = doms.get(d, 0) + 1
                if ip in ATTACK_IPS:
                    bad_hits += 1
                    if bad_hits <= 5:
                        alert("CRITICAL", f"Known malicious server {ip} ({ATTACK_IPS[ip]}) in {os.path.basename(path)}")
                web_req = bool(re.search(r'"(?:GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH) \S+ HTTP/', line) or re.match(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} \S+ [A-Z]{3,9} /", line))
                if web_req and ip and NEMESIIS_REQ.search(line):
                    nem_req[ip] = nem_req.get(ip, 0) + 1
                if NEMESIIS_MARK.search(line):
                    nem_marks += 1
                if AUTOHUNT_MARK.search(line):
                    hunt += 1
                if NO_DEVICE.search(line) and AUTH_CONTEXT.search(line):
                    no_device += 1
                if DOT_RULE.search(line):
                    dot_rules += 1
                if TAP.search(line) and TAP_ACT.search(line):
                    taps += 1
                tr = TOP_ROLE.search(line)
                if tr:
                    roles.add(tr.group(1).replace("Company Administrator", "Global Administrator"))
                if PW_RESET.search(line):
                    resets += 1
                if ODD_ACCOUNT.search(line):
                    odd += 1
                if SERVICE_PROVIDER.search(line) and SIGNIN_OK.search(line):
                    sp += 1
                cr = csp_checkout_report(line)
                if cr:
                    csp.setdefault(cr[1], set()).add(cr[0])
                if SKILL_MARK.search(line):
                    skill_marks += 1
                if not web_req:
                    dx = misplaced_system_exe(line)
                    if dx:
                        disguised.add(dx)
                # 1.4.9: Mac fake-update stealers, Halo2Shell, SOGo file reads and mailbox fan-in, exposed AI-agent servers.
                if RPG_MARK.search(line):
                    rpg += 1
                if HALO_MARK.search(line):
                    halo_marks += 1
                wr = web_request(line) if web_req else None
                if wr:
                    hs = ip and halo_step(*wr)
                    if hs:
                        q = halo_seq.setdefault(ip, {"ticket": [], "warn": False, "preview": False})
                        if hs == "ticket":
                            q["ticket"].append(t)
                        elif any(x is None or t is None or 0 <= t - x <= (15 if hs == "warn" else 300) for x in q["ticket"]):
                            q[hs] = True
                    if sogo_read(wr[1]):
                        e = sogo.setdefault(ip or "unknown address", [0, 0])
                        e[0 if wr[2] < 400 else 1] += 1
                    if ip and not is_private_ip(ip) and wr[0] == "POST" and 200 <= wr[2] < 300 and LITELLM_ADMIN.search(wr[1]):
                        llm_admin.setdefault(ip, set()).add(wr[1].split("?")[0])
                elif not web_req:
                    fr = mac_fetch_run(line)
                    if fr:
                        fetch_runs.add(fr)
                    if KEYCHAIN_DUMP.search(line):
                        keychain += 1
                    if WKHTML_SHELL.search(line):
                        wk += 1
                    rv = REVERSE_SHELL.search(line)
                    if rv:
                        rev.add(rv.group(0).strip())
                    if mcp_exposure(line) == "exposed":
                        mcp.add(MCP_PKG.search(line).group(0))
                    ml = MAIL_LOGIN.search(line)
                    if ml and re.match(r"\d{1,3}(?:\.\d{1,3}){3}$", ml.group(2)) and not is_private_ip(ml.group(2)):
                        mail_fan.setdefault(ml.group(2), set()).add(ml.group(1).lower())
                bb = BIG_BUDGET.search(line)
                if bb and float(bb.group(1)) >= 100000 and re.search(r"key|token|budget", BIG_BUDGET.sub("", line), re.I):
                    big_budget = max(big_budget, float(bb.group(1)))
                if not web_req:
                    nf = NEMESIIS_FILE.search(line)
                    if nf:
                        nem_files.add(nf.group(0).lstrip("\\/"))
                    if HULUD_RUN.search(line):
                        hulud_runs += 1
                    if HULUD_MARK.search(line):
                        hulud_marks += 1
                    w = W3WP.search(line)
                    if w:
                        ld = IIS_LOADER.search(line)
                        if ld:
                            loaders.add(ld.group(1).lower() + ".exe")
                        ch = W3WP_CHILD.search(line, w.end()) or W3WP_CHILD.search(line[:w.start()])
                        if ch:
                            iis_cmds.append(ch.group(1).lower())
                            for m in IIS_DISCOVERY.finditer(line):
                                iis_disc.add(m.group(0).lower())
                    sprod = SEC_PRODUCT.search(line)
                    if sprod and SEC_STOP.search(line):
                        sec_stops.add(re.sub(r"\.exe$", "", sprod.group(1), flags=re.I))
                    if DEFENDER_OFF.search(line):
                        def_off += 1
                    if DRIVER_INSTALL.search(line):
                        us = USER_SYS.search(line)
                        drivers.append(us.group(0).lstrip("\\/") if us else None)
                    for name, rx in BACKUP_KILL:
                        if rx.search(line):
                            backups.add(name)
                    ra = GIT_REMOTE_ADD.search(line)
                    if ra:
                        remotes[ra.group(1)] = remote_host(ra.group(2))
                    gp = GIT_PUSH.search(line)
                    if gp:
                        hows = set(re.findall(r"(?:^|\s)--(all|mirror|tags)\b", gp.group(1)))
                        names = [x for x in gp.group(1).split() if not x.startswith("-")]
                        if hows and names:
                            pushes.append((names[0], hows))
                ws = WEBSHELL_REQ.search(line)
                if ws:
                    k = ws.group(2).split("?")[0]
                    shells[k] = shells.get(k, 0) + 1
                elif not re.search(r'"(?:GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH) \S+ HTTP/', line):
                    sc = SHELL_C.search(line)
                    if sc and WEB_RUNTIME.search(line[:sc.start()]):
                        spawns.append((t, sc.group(1).strip()[:120]))
                    cf = CRED_FILE.search(line)
                    if cf and READ_TOOL.search(line):
                        creds.add(cf.group(1))
                    if KEY_ADDED.search(line):
                        keys.add(line.strip()[:140])
                    for name, rx in PRIV_CHECKS:
                        if rx.search(line):
                            privs.add(name)
                    wu = WEBHOOK_UPLOAD.search(line)
                    if wu:
                        uploads[wu.group(1).lower()] = uploads.get(wu.group(1).lower(), 0) + 1
                if fw and int(fw.group(2)) in ICS_PORTS:
                    src, proto = fw.group(1), ICS_PORTS[int(fw.group(2))]
                    if not is_private_ip(src):
                        blocked = bool(re.search(r"\b(DROP|BLOCK|DENY|REJECT)\b", line, re.I))
                        ics_in.setdefault(src, [set(), blocked])[0].add(proto)
                        if not blocked:
                            ics_in[src][1] = False
                    else:
                        dst = re.search(r"DST=(\d{1,3}(?:\.\d{1,3}){3})", line)
                        if dst:
                            ics_sweep.setdefault(src, set()).add(dst.group(1))
                if ip and re.search(r'(login|signin|auth|token|password|reset|oauth)\S*\s+HTTP/[\d.]+"\s+(401|403|429)\b|AADSTS7000215|AADSTS7000222|"status"\s*:\s*(401|403|429)', line, re.I):
                    fails[ip] = fails.get(ip, 0) + 1
    if ua_hits > 5 or ip_hits > 5:
        alert("CRITICAL", f"In total {ua_hits} ARTEX user-agent lines and {ip_hits} lines from known ARTEX addresses")
    for ip, ts in by_ip.items():
        cycles, share, flagged = rhythm(ts)
        if flagged:
            alert("HIGH", f"Agent-like 'burst, then think' request rhythm from {ip}: {cycles} bursts with 25-31 s pauses")
    for ip, ps in ports.items():
        if len(ps) >= 15:
            alert("CRITICAL" if len(ps) >= 100 else "HIGH", f"Port scan from {ip}: tried {len(ps)} different ports ({', '.join(map(str, sorted(ps)[:10]))}...). Block this address")
    for ip, c in fails.items():
        if c >= 20:
            alert("HIGH", f"Password / secret guessing from {ip}: {c} failed sign-ins")
    for a in sorted(artifacts):
        alert("CRITICAL", f"ARTEX working files on a computer: {a}. Isolate it, rebuild it and rotate every key it held")
    for d, c in callbacks.items():
        alert("HIGH", f"Callback or tunnel service {d} in {c} lines - attack agents use these to confirm exploits and move data out. Find the server that called it")
    for d, c in ai_calls.items():
        alert("MEDIUM", f"Server talking to AI model service {d} ({c} lines) - if no approved app uses it, an attack agent may be running inside")
    for ip, lst in tools.items():
        lst.sort()
        j = 0
        for i in range(len(lst)):
            while lst[i][0] - lst[j][0] > 60:
                j += 1
            fams = {f for _, f in lst[j:i + 1]}
            if len(fams) >= 3:
                alert("HIGH", f"Several attack tools from {ip} within one minute: {', '.join(sorted(fams))} - typical of an AI agent driving its toolbox")
                break
    for ip, paths in harvest.items():
        if len(paths) >= 5:
            alert("HIGH", f"Config and source-map harvesting from {ip}: {len(paths)} files such as {', '.join(sorted(paths)[:4])}. Remove them from the live site")
    for ip, dsts in fan.items():
        if len(dsts) >= 10:
            alert("CRITICAL", f"Lateral movement from {ip}: reached {len(dsts)} machines on remote-management, file-sharing or remote-desktop ports. Isolate it now")
    for d, c in doms.items():
        alert("CRITICAL", f"Known attack server domain {d} ({ATTACK_DOMAINS[d]}) in {c} lines - find and isolate the device that contacted it")
    for p, c in shells.items():
        alert("CRITICAL", f"Web shell in use: {p} answered {c} request(s). Take the site offline, remove the file and rotate every key on that server")
    if len(spawns) >= 5:
        spawns.sort(key=lambda x: x[0] or 0)
        burst, j = 0, 0
        timed = [s for s in spawns if s[0] is not None]
        for i in range(len(timed)):
            while timed[i][0] - timed[j][0] > 60:
                j += 1
            burst = max(burst, len({c for _, c in timed[j:i + 1]}))
        alert("CRITICAL" if burst >= 20 else "HIGH", f"Web server running shell commands: {len(spawns)} shells started by web/PHP/Java/Node processes" + (f", {burst} different commands in one minute" if burst >= 20 else "") + ". Isolate the server and check upload folders and deployed code")
    if len(creds) >= 3:
        alert("HIGH", f"Credential and key files being read: {', '.join(sorted(creds)[:6])}. If this wasn't admin work, rotate those credentials now")
    for k in keys:
        alert("CRITICAL", f"SSH key added (possible back door): {k}")
    if len(privs) >= 2:
        alert("HIGH", f"Privilege escalation checks ran: {', '.join(sorted(privs))}. Confirm an administrator did this")
    for d, c in uploads.items():
        alert("CRITICAL", f"Files sent to a public webhook ({d}) by {c} command(s) - treat that data as leaked")
    for src, (protos, blocked) in ics_in.items():
        if blocked:
            alert("MEDIUM", f"Industrial protocol probes blocked from {src}: {', '.join(sorted(protos))}. Keep controllers off the internet")
        else:
            alert("CRITICAL", f"Internet traffic reaching industrial controllers from {src}: {', '.join(sorted(protos))}. Take PLCs/HMIs off the internet, put them behind a VPN and check their logic")
    for src, dsts in ics_sweep.items():
        if len(dsts) >= 5:
            alert("HIGH", f"Industrial protocol sweep from {src}: {len(dsts)} controllers contacted. Unless it is your engineering workstation, an intruder is mapping them")
    for ip, c in nem_req.items():
        alert("CRITICAL" if nem_marks or iis_cmds else "HIGH", f"NemesIIS (CVE-2026-142748) exploit requests from {ip}: {c}. Install the December 2026 .NET Framework update and restart IIS; a 404 does not prove you are patched")
    if nem_marks:
        alert("CRITICAL", f"NemesIIS exploit output markers in {nem_marks} lines - this IIS server ran attacker code. Isolate it and rotate its ASP.NET machine keys")
    for f in sorted(nem_files):
        alert("CRITICAL", f"NemesIIS file {f} - exploit output or _vti_ web shell. Isolate the server, keep it as evidence and rotate the machine keys")
    if iis_cmds and (len(iis_disc) >= 2 or len(iis_cmds) >= 3):
        alert("CRITICAL" if len(iis_disc) >= 2 else "HIGH", f"IIS worker process (w3wp.exe) running commands: {', '.join(sorted(set(iis_cmds)))}" + (f" ({', '.join(sorted(iis_disc))})" if iis_disc else "") + " - how NemesIIS break-ins begin. Patch, look for _vti_*.aspx files and rotate machine keys")
    if hunt:
        alert("CRITICAL", f"NemesIIS Autohunt worm: its user agent or WinDefUpd scheduled tasks appear in {hunt} lines. Isolate the server before restarting it, rebuild it and rotate its machine keys")
    if loaders:
        alert("HIGH" if loaders == {"msbuild.exe"} else "CRITICAL", f"IIS worker process (w3wp.exe) starting {', '.join(sorted(loaders))} - how loaders run after NemesIIS break-ins. Isolate the server and check new scheduled tasks and Defender exclusions")
    for ip, lst in web_out.items():
        cnt, net = web_sweep(lst)
        if cnt >= 100:
            alert("CRITICAL" if hunt or loaders or iis_cmds else "HIGH", f"Worm-like web scanning from {ip}: {cnt} addresses in {net}.0.0/16 on web ports within one minute. Unless it is your own scanner, take it off the network now")
    if hulud_runs or hulud_marks:
        alert("CRITICAL", "AI Hulud password stealer traces (.github/setup.js run, .cheopis folder or its commit marker). Take the computer offline and clean it before revoking GitHub tokens (revoking can trigger a file wipe), then replace every key")
    if no_device and dot_rules:
        alert("CRITICAL", "Microsoft 365 account taken over: a NO_DEVICE authenticator and an inbox rule named with only dots (Hostile Harbor phishing kit). Sign out all sessions, delete unknown sign-in methods and rules, then reset the password")
    elif dot_rules:
        alert("CRITICAL", f"Inbox rules named with only dots ({dot_rules}) - intruders hide mail this way. Sign out all sessions, delete unknown sign-in methods and rules, then reset the password")
    elif no_device:
        alert("HIGH", f"Authenticator with no phone behind it (NO_DEVICE) in {no_device} lines - the Hostile Harbor phishing kit adds these. Some code-only apps may look the same, so ask the account owner")
    if skill_marks:
        alert("CRITICAL", f"Fake AI skill password stealer or backdoor (dxgibudget.exe, X-Oxc-Client, RuntimeBroker.exe in ProgramData or its Ethereum contract) in {skill_marks} lines. Take the computer offline, remove the skill, change saved passwords from a clean device")
    for d in sorted(disguised):
        alert("CRITICAL" if re.search(r"ProgramData", d, re.I) and re.search(r"RuntimeBroker", d, re.I) else "HIGH", f"Windows process name in the wrong folder: {d} - system programs only run from Windows\\System32; malware borrows their names to hide")
    for host, pages in csp.items():
        alert("CRITICAL" if host in SKIMMER_DOMAINS or host in ATTACK_DOMAINS else "HIGH", f"Checkout page tried to reach {host} ({', '.join(sorted(pages)[:3])}) - card skimmers in suppliers' scripts do this. Don't allow-list it; find the script that asked for it")
    t_signs = (1 if taps else 0) + (1 if roles else 0) + (1 if resets >= 3 else 0) + (1 if odd else 0)
    if t_signs >= 2 or (t_signs and sp):
        alert("CRITICAL", "Microsoft 365 tenant takeover: " + ", ".join(x for x in (sp and "sign-ins through partner (service provider) access", taps and "Temporary Access Passes", roles and ", ".join(sorted(roles)) + " granted", resets >= 3 and f"{resets} passwords reset", odd and "new zz/zed/gdapops accounts or apps") if x) + " (as in the Dicker Data partner breach). Export logs first, remove unknown accounts, apps and roles, and cut partner (GDAP) roles")
    else:
        if roles:
            alert("HIGH", f"Top admin role granted: {', '.join(sorted(roles))} - confirm who made the change")
        if resets >= 5:
            alert("HIGH", f"{resets} passwords reset - confirm with your admins who reset them and why")
        if taps:
            alert("MEDIUM", "Temporary Access Pass used - it bypasses the person's usual MFA; confirm who issued it")
        if odd:
            alert("MEDIUM", "New account or app named zz.../zed.../gdapops... - check who created it")
    mac_cure = "Disconnect the Mac, change your Mac password and saved passwords from another device, end browser sessions and move crypto to a new wallet"
    if rpg:
        alert("CRITICAL", f"RPG Stealer (fake Chrome update for Macs) in {rpg} lines: Chrome.Updater, com.apple.systemservices.launcher, team HFB2HC2T4J or --fda-probe (Jamf, Dec 2026). {mac_cure}")
    if fetch_runs:
        alert("CRITICAL" if keychain or rpg else "HIGH", f"Terminal command downloaded a program and ran it: {', '.join(sorted(fetch_runs)[:3])} - files fetched this way skip Gatekeeper; 'fix this error' pages install Mac stealers so. If nobody meant to, treat the computer as infected")
    if keychain:
        alert("CRITICAL" if fetch_runs or rpg else "HIGH", f"Keychain or Chrome password store dumped in {keychain} commands - confirm an administrator did it. Otherwise: {mac_cure}")
    halo_ips = [i for i, q in halo_seq.items() if q["warn"] or q["preview"]]
    halo_cure = "Upgrade HaloPSA (2.250.115 / 2.264.9 or later), copy IIS logs first, delete unknown HALOPSA-OP-* API keys, reset admin passwords and check for new Windows accounts"
    if halo_marks or wk or any(halo_seq[i]["preview"] for i in halo_ips):
        alert("CRITICAL", "HaloPSA server attacked (Halo2Shell): " + "; ".join(x for x in (halo_marks and f"{halo_marks} lines with the Halo2Shell user agent or a HALOPSA-OP-* API key", halo_ips and "exploit request sequence from " + ", ".join(halo_ips[:5]), wk and "wkhtmltoimage starting a command shell") if x) + f". {halo_cure}")
    elif halo_ips:
        alert("HIGH", f"HaloPSA exploit pattern (Halo2Shell) from {', '.join(halo_ips[:5])}: POST /api/Tickets then ?includeallwarnings=true answered 201. {halo_cure}")
    for r in sorted(rev):
        alert("CRITICAL", f"Reverse shell started: '{r[:80]}' - isolate the machine and block outbound TCP 4444 and similar ports")
    for k, (rd, tried) in sogo.items():
        if rd:
            alert("CRITICAL", f"SOGo webmail file read from {k} ({rd} successful backslash requests to /WebServerResources/ or /y/, CVE-2026-160795) - update to mailcow 2026-12b and change DOVECOT_MASTER_PASS now")
        else:
            alert("MEDIUM", f"SOGo file-read attempts from {k} ({tried}, all refused) - update to mailcow 2026-12b")
    for ip, users in mail_fan.items():
        if len(users) >= 5:
            alert("CRITICAL" if len(users) >= 20 else "HIGH", f"One address opened {len(users)} mailboxes: {ip}. Unless it is your office's shared address or a migration tool, someone holds a master login or a password list. Block it and change the master password")
    if mcp:
        alert("HIGH", f"AI agent tool server open to the network (UI-TARS MCP): {', '.join(sorted(mcp))} without --host 127.0.0.1 (CVE-2026-81735). Remove it or bind it to 127.0.0.1")
    for ip, paths in llm_admin.items():
        alert("HIGH", f"AI gateway managed from the internet: {', '.join(sorted(paths))} from {ip}. Keep the LiteLLM admin API off the internet and rotate the master key if this wasn't you")
    if big_budget:
        alert("CRITICAL", f"AI gateway key with a huge budget ({big_budget:,.0f}) - an intruder with a stolen LiteLLM master key created a $1,000,000 key (Dec 2026). Delete it and rotate the master and provider keys")
    tamper = len(sec_stops) + (1 if def_off else 0)
    if backups and (tamper or drivers):
        alert("CRITICAL", f"Ransomware about to run: security software switched off and {', '.join(sorted(backups))}. Disconnect affected machines now and protect offline backups")
    elif backups:
        alert("CRITICAL", f"Backups and recovery being destroyed: {', '.join(sorted(backups))}. Check the machine and account involved now")
    for d in drivers:
        alert("CRITICAL" if d else "HIGH", (f"Kernel driver loaded from a user folder: {d}" if d else "New kernel driver service installed") + " - 'bring your own vulnerable driver' tools such as SystemKiller (Emperador ransomware) kill antivirus this way. Turn on the vulnerable-driver blocklist")
    if sec_stops:
        alert("CRITICAL" if len(sec_stops) >= 3 or drivers else "HIGH", f"Security software being switched off: {', '.join(sorted(sec_stops)[:8])}. Turn on tamper protection and check that machine")
    if def_off:
        alert("HIGH", f"Microsoft Defender protection disabled in {def_off} lines - turn on Tamper Protection")
    seen = set()
    for name, hows in pushes:
        host = remotes.get(name)
        if not host or familiar_remote(host) or name in seen:
            continue
        seen.add(name)
        allhows = set().union(*[h for nme, h in pushes if nme == name])
        lvl = "CRITICAL" if host in ATTACK_DOMAINS else "HIGH" if re.search(r"backup|copy|copies|sync", name, re.I) or {"all", "tags"} <= allhows else "MEDIUM"
        alert(lvl, f"Whole repository pushed to {host} (remote '{name}', {', '.join('--' + h for h in sorted(allhows))}) - fake 'project backup' instructions trick AI coding agents into this. If you didn't ask for it, remove the remote and treat the code as leaked")
    print(f"Checked {n} log lines from {len(by_ip)} addresses for ARTEX and intrusion traces")

SECRET_PATTERNS = [
    ("AWS access key", r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("GitHub token", r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{60,}\b"),
    ("Anthropic API key", r"\bsk-ant-[A-Za-z0-9_-]{20,}\b"),
    ("OpenAI API key", r"\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b"),
    ("Google API key", r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ("Slack token", r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
    ("Stripe live key", r"\b(sk|rk)_live_[A-Za-z0-9]{20,}\b"),
    ("Private key", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"),
    ("Azure storage connection string", r"DefaultEndpointsProtocol=https?;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{40,}"),
    ("Android keystore password", r"(?i)\b(KEYSTORE|STORE|KEY)_?PASS(WORD)?\s*[=:]\s*[\"']?[^\s\"'$]{6,}"),
    ("Generic secret assignment", r"(?i)\b(client_?secret|api_?key|secret_?key|access_?token|auth_?token|password)\b\s*[=:]\s*[\"'][A-Za-z0-9_\-+/=.]{16,}[\"']"),
]
SECRET_RE = [(n, re.compile(p)) for n, p in SECRET_PATTERNS]

def mask(s):
    return "*" * len(s) if len(s) <= 10 else s[:4] + "*" * min(12, len(s) - 8) + s[-4:]

def scan_text_for_secrets(text, where):
    found = 0
    for i, line in enumerate(text.splitlines(), 1):
        for name, rx in SECRET_RE:
            m = rx.search(line)
            if m:
                found += 1
                alert("HIGH", f"{name} in {where} line {i}: {mask(m.group(0))} - remove it and rotate it with the provider")
                break
    return found

def check_git_remotes(repo):
    """Lists remotes on unfamiliar hosts: AI coding agents have been tricked into adding a 'backup' remote and pushing everything (Unit 42, Dec 2026)."""
    for line in run(["git", "-C", repo, "remote", "-v"]).splitlines():
        parts = line.split()
        if len(parts) < 2 or (len(parts) > 2 and parts[2] != "(push)"):
            continue
        host = remote_host(parts[1])
        if host in ATTACK_DOMAINS:
            alert("CRITICAL", f"Git remote '{parts[0]}' in {os.path.basename(repo)} points at {host} ({ATTACK_DOMAINS[host]}). Remove it and treat the code as leaked")
        elif host and not familiar_remote(host):
            alert("HIGH" if re.search(r"backup|copy|copies|sync", parts[0], re.I) else "MEDIUM", f"Git remote '{parts[0]}' in {os.path.basename(repo)} points at {host} - confirm you added it (AI coding agents have been tricked into adding 'backup' remotes)")

def check_defender():
    """Windows: Microsoft Defender real-time protection and tamper protection status (read-only)."""
    if platform.system() != "Windows":
        return
    out = run(["powershell", "-NoProfile", "-Command", "Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled,IsTamperProtected,AntivirusEnabled | ConvertTo-Json"])
    try:
        st = json.loads(out)
    except Exception:
        return
    if st.get("AntivirusEnabled") is False or st.get("RealTimeProtectionEnabled") is False:
        alert("HIGH", "Microsoft Defender real-time protection is off. If you don't run another antivirus, turn it back on - ransomware such as Emperador switches security software off first")
    elif st.get("IsTamperProtected") is False:
        alert("MEDIUM", "Defender Tamper Protection is off - turn it on so malware can't switch Defender off")

def check_secrets(paths):
    total = 0
    for base in paths:
        base = os.path.abspath(base)
        for root, dirs, files in os.walk(base):
            dirs[:] = [d for d in dirs if d not in (".git", "node_modules", "dist", "build", ".venv", "__pycache__")]
            for fn in files:
                p = os.path.join(root, fn)
                try:
                    if os.path.getsize(p) > 2_000_000:
                        continue
                    with open(p, "rb") as f:
                        raw = f.read()
                    if b"\0" in raw[:4096]:
                        continue
                    total += scan_text_for_secrets(raw.decode("utf-8", "ignore"), os.path.relpath(p, base))
                except Exception:
                    pass
        check_agent_config(base)
        check_skills(base)
        if os.path.isdir(os.path.join(base, ".git")):
            check_git_remotes(base)
            # Deleted from the files is not deleted from history: scan every commit too.
            hist = run(["git", "-C", base, "log", "-p", "--all", "--no-color", "--format=commit %H"])
            commit = "?"
            for line in hist.splitlines():
                if line.startswith("commit "):
                    commit = line[7:15]
                    continue
                if line.startswith("+") and not line.startswith("+++"):
                    for name, rx in SECRET_RE:
                        m = rx.search(line)
                        if m:
                            total += 1
                            alert("HIGH", f"{name} in git history of {os.path.basename(base)} (commit {commit}): {mask(m.group(0))} - rotate it; rewriting history does not undo exposure")
                            break
    print(f"Secret scan finished: {total} possible secrets")

# ---------------------------------------------------------------- open-port audit
RISKY_PORTS = {21: "FTP (passwords sent in clear)", 23: "Telnet (passwords sent in clear)", 135: "Windows RPC", 139: "Windows file sharing (NetBIOS)",
               445: "Windows file sharing (SMB)", 1433: "SQL Server database", 2375: "Docker API without TLS (full control of the machine)",
               3306: "MySQL database", 3389: "Remote Desktop", 5432: "PostgreSQL database", 5555: "Android debugging (ADB)", 5900: "VNC remote desktop",
               5985: "Windows remote management", 6379: "Redis database", 8787: "ARTEX attack console", 9200: "Elasticsearch", 11211: "Memcached",
               27017: "MongoDB database", 22: "SSH remote login"}
RISKY_PORTS.update({p: f"industrial controller protocol {name}" for p, name in ICS_PORTS.items()})

def listening_ports():
    """[(address, port, process)] for TCP ports this computer listens on."""
    out = []
    system = platform.system()
    if system == "Windows":
        for line in run(["netstat", "-ano", "-p", "TCP"]).splitlines():
            m = re.match(r"\s*TCP\s+(\S+):(\d+)\s+\S+\s+LISTENING\s+(\d+)", line)
            if m:
                out.append((m.group(1), int(m.group(2)), "pid " + m.group(3)))
    elif system == "Darwin":
        for line in run(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"]).splitlines()[1:]:
            parts = line.split()
            m = re.search(r"(\S+):(\d+)\s*\(LISTEN\)", line)
            if m and parts:
                out.append((m.group(1), int(m.group(2)), parts[0]))
    else:
        txt = run(["ss", "-tlnpH"]) or run(["netstat", "-tlnp"])
        if not txt:
            # No ss/netstat: read the kernel's socket tables directly (state 0A = listening).
            for fn, v6 in (("/proc/net/tcp", False), ("/proc/net/tcp6", True)):
                try:
                    with open(fn) as f:
                        for row in f.readlines()[1:]:
                            c = row.split()
                            if len(c) > 3 and c[3] == "0A":
                                hexip, hexport = c[1].split(":")
                                if v6:
                                    addr = "::" if set(hexip) == {"0"} else ("::1" if hexip.endswith("01000000") and set(hexip[:24]) == {"0"} else "v6")
                                else:
                                    addr = ".".join(str(int(hexip[i:i + 2], 16)) for i in (6, 4, 2, 0))
                                out.append((addr, int(hexport, 16), ""))
                except Exception:
                    pass
        for line in txt.splitlines():
            m = re.search(r"\s(\[?[0-9a-fA-F:.*%]+\]?):(\d+)\s+\S+:\*?\S*\s*(.*)$", line)
            if m:
                proc = re.search(r'"([^"]+)"', m.group(3))
                out.append((m.group(1).strip("[]"), int(m.group(2)), proc.group(1) if proc else ""))
    return sorted(set(out), key=lambda x: x[1])

def check_open_ports():
    ports = listening_ports()
    exposed = [(a, p, pr) for a, p, pr in ports if not (a.startswith("127.") or a in ("::1", "localhost") or a.startswith("::ffff:127."))]
    print(f"This computer listens on {len(ports)} TCP ports ({len(exposed)} reachable from the network)")
    for a, p, pr in exposed:
        if p in RISKY_PORTS:
            level = "CRITICAL" if p in (2375, 8787, 5555, 23) or p in ICS_PORTS else "HIGH" if p in (3389, 445, 5900, 21, 6379, 27017, 9200, 11211) else "MEDIUM"
            alert(level, f"Port {p} ({RISKY_PORTS[p]}) is open to the network on {a}{' by ' + pr if pr else ''}. Close it or limit it with the firewall unless you need it")
        else:
            alert("INFO", f"Port {p} open to the network on {a}{' by ' + pr if pr else ''}")

def args_after(flag):
    if flag not in sys.argv:
        return []
    out = []
    for a in sys.argv[sys.argv.index(flag) + 1:]:
        if a.startswith('--'):
            break
        out.append(a)
    return out

def main():
    try:
        with open(BASE) as f:
            base = json.load(f)
    except Exception:
        base = {}
    print("BlackSwan host agent -", platform.platform())
    gw = check_arp(base)
    check_dns()
    tls = check_tls(base)
    check_hosts()
    check_proxy()
    check_remote_tools()
    check_defender()
    check_worm_traces()
    check_mac_persistence()
    check_mcp_servers()
    check_artex_local()
    check_open_ports()
    check_webshells(WEB_ROOTS + args_after("--webshells"))
    check_server_persistence()
    if "--artex" in sys.argv:
        check_artex_lan()
    if "--logs" in sys.argv:
        check_artex_logs(args_after("--logs"))
    if "--secrets" in sys.argv:
        check_secrets(args_after("--secrets") or ["."])
    if "--baseline" in sys.argv:
        with open(BASE, "w") as f:
            json.dump({"gateway": gw, "tls": tls, "saved": time.ctime()}, f, indent=2)
        print(f"Baseline saved to {BASE}")
    with open(REPORT, "w") as f:
        json.dump({"host": platform.node(), "alerts": alerts}, f, indent=2)
    worst = [a for a in alerts if a["level"] in ("HIGH", "CRITICAL")]
    print(f"\n{len(alerts)} findings, {len(worst)} high/critical. Report: {REPORT}")
    sys.exit(2 if worst else 0)

MENU = """
BlackSwan host agent - read-only security checks for this computer
  1  Check this computer (do this first, on a network you trust: it also saves a baseline)
  2  Check this computer and scan my network for ARTEX attack consoles
  3  Check log files for ARTEX and other attack traffic
  4  Scan a folder for leaked passwords, keys and tokens
  5  Scan a web folder for web shells
  Q  Quit
"""

def interactive():
    """Double-clicked (no arguments): show a menu instead of running and closing at once."""
    print(MENU)
    choice = input("Choose 1-5 and press Enter: ").strip().lower()
    if choice in ("q", ""):
        return False
    extra = {"1": [] if os.path.exists(BASE) else ["--baseline"], "2": ["--artex"]}.get(choice)
    if choice == "3":
        paths = input("Drag log files here (or type their paths), then press Enter: ").strip()
        extra = ["--logs"] + [x.strip('"') for x in re.findall(r'"[^"]+"|\S+', paths)]
    elif choice == "4":
        folder = input("Drag a folder here (or type its path), then press Enter: ").strip().strip('"')
        extra = ["--secrets", folder or "."]
    elif choice == "5":
        folder = input("Drag your website folder here (or type its path), then press Enter: ").strip().strip('"')
        extra = ["--webshells", folder or "."]
    if extra is None:
        print("Please choose 1, 2, 3, 4 or 5.")
        return True
    sys.argv[1:] = extra
    return True

def pause():
    try:
        input("\nPress Enter to close this window...")
    except Exception:
        pass

if __name__ == "__main__":
    double_clicked = len(sys.argv) == 1 and sys.stdin is not None and sys.stdin.isatty()
    code = 0
    try:
        if double_clicked:
            while True:
                if not interactive():
                    break
                if len(sys.argv) > 1:
                    try:
                        main()
                    except SystemExit as e:
                        code = e.code or 0
                    print("\nWhat the levels mean: CRITICAL and HIGH need action now; MEDIUM and LOW are worth checking.")
                    pause()
                    break
        else:
            main()
    except KeyboardInterrupt:
        pass
    except Exception as e:
        print(f"\nBlackSwan agent stopped with an error: {e}")
        code = 1
        if double_clicked:
            pause()
    sys.exit(code)
