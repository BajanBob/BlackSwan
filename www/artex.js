// BlackSwan ARTEX Shield: finds traces of the ARTEX agentic attack framework (and tools built on it, such as AntiFox)
// in web, proxy, firewall and sign-in logs. Pure functions; mirrored by the desktop agent (--logs) and matlab/bs_artex_rhythm.m.
//
// Indicators come from public reporting by Microsoft Threat Intelligence, Unit 42, CrowdStrike, Censys, BadByte and
// StepSecurity (July–November 2026), plus Sophos, Cisco Talos, ThreatDefence, SOCRadar, Elastic and CERT-In (November 2026).
// Attacker infrastructure changes quickly: treat IP matches as leads, not proof. The behaviour checks (rhythm, tool mixing,
// config harvesting, callbacks, lateral fan-out) keep working when ARTEX operators change servers and user agents.
//
// 1.4.5 adds Intrusion Watch: web-shell use, web servers running shell commands, credential-file reads, privilege checks and
// files posted to webhooks (Microsoft Threat Intelligence on CyberStrikeAI Linux intrusions, 1 Dec 2026; Unit 42, 24 Nov 2026),
// and industrial-controller exposure (Unit 42 / The Hacker News on TGR-STA-1128 attacks on water and energy PLCs, 3 Dec 2026).
//
// 1.4.6 adds: NemesIIS watch (CVE-2026-142748 on IIS + classic ASP.NET: IIS worker running discovery commands, exploit request
// shapes, read-back and _vti_ web-shell files; Huntress and Sophos, 9–10 Dec 2026), ransomware precursors (security software
// stopped, vulnerable kernel drivers loaded from user folders, backups deleted; Symantec on Emperador / SystemKiller, 9 Dec 2026)
// and AI coding-agent repository theft (whole repo pushed to a just-added unfamiliar remote; Unit 42 via The Hacker News, 8 Dec 2026).
//
// 1.4.7 adds: NemesIIS Autohunt worm (IIS worker starting iis.exe / iisadmin.exe loaders, WinDefUpd tasks, one machine sweeping a
// whole /16 on web ports; ESET via The Hacker News, 15 Dec 2026), AI Hulud (AI coding-agent and editor settings that run a planted
// .github/setup.js; AIR Security, 14 Dec 2026) and Microsoft 365 takeover signs (code-only NO_DEVICE authenticator, dot-named inbox
// rules, security info added right after sign-ins from two addresses; Huntress on Hostile Harbor, 14 Dec 2026).
//
// 1.4.8 adds: fake AI agent skills (SKILL.md that runs a bundled script on install, helpers that decode and run hidden code, the
// dxgibudget.exe stealer and RuntimeBroker.exe backdoor; JFrog on LeaderboardCoup, 21–23 Dec 2026), Windows process names running
// from the wrong folder, checkout card skimmers (card fields + WebRTC or decoded code sending data out, CSP reports from checkout
// pages; Sansec on RenCommerce and QuickFetch, Lowe's / UserWay, 17–23 Dec 2026) and Microsoft 365 tenant takeover through partner
// admin access (Temporary Access Passes, new zz / zed / gdapops accounts, top admin roles, bulk password resets; Dicker Data, 22 Dec 2026).
//
// 1.4.9 adds: Mac fake-update stealers (a pasted Terminal command that downloads a program to /tmp and runs it, keychain dumps, the
// RPG Stealer's Chrome.Updater / com.apple.systemservices.launcher traces; Jamf Threat Labs, 29 Dec 2026), Halo2Shell attacks on
// self-hosted HaloPSA (the POST /api/Tickets exploit sequence, HALOPSA-OP-* API keys, wkhtmltoimage starting shells, --reverse shells;
// Huntress, 28–29 Dec 2026), mailcow / SOGo file reads (backslash requests to /WebServerResources/ or /y/, CVE-2026-160795) and one
// address opening many mailboxes, and exposed AI-agent servers (UI-TARS MCP servers listening on the network, CVE-2026-81735; LiteLLM
// management calls from the internet and virtual keys with huge budgets; The Hacker News, 28–29 Dec 2026).

export const ARTEX_IOCS = {
  updated: '2026-12-31',
  userAgents: [/artex-enrich\/\d/i, /\bnorma\/0\.\d/i, /compatible;\s*artex\/\d/i, /compatible;\s*infra-hunt\/\d/i, /verify-911-probe\/\d/i, /artex-pentest\/\d/i, /\bartex\b/i],
  ips: {
    '91.92.240.238': 'ARTEX server (Storm-3358)', '85.11.168.45': 'ARTEX server (Storm-3358)', '178.16.54.129': 'ARTEX server (Storm-3358)', '31.77.229.35': 'ARTEX server (Storm-3358)',
    '199.19.77.84': 'App sign-ins with credentials found on GitHub', '65.87.223.26': 'Recon and exploit attempts on AI workloads', '157.22.126.128': 'Recon and exploit attempts on AI workloads',
    '144.172.64.60': 'Storm-0940 infrastructure', '144.172.64.99': 'Storm-0940 infrastructure', '144.172.64.128': 'Storm-0940 infrastructure',
    '38.244.50.120': 'ARTEX server (finance attacks)', '154.64.252.77': 'ARTEX agent traffic', '183.1.65.106': 'ARTEX agent traffic', '95.169.20.166': 'ARTEX agent traffic', '203.190.1.60': 'ARTEX agent traffic',
    '43.240.29.11': 'CyberStrikeAI attack-agent server (seen alongside ARTEX)',
    '2.26.80.51': 'CyberStrikeAI console (Linux ISP intrusion, Microsoft)', '78.47.123.137': 'CyberStrikeAI downloads and relay (Microsoft)',
  },
  ja4: ['t13d3013h1_1d37bd780c83_8537cf56674e', 't13d3013h2_1d37bd780c83_8537cf56674e', 't13d3014h1_1d37bd780c83_5ae85263eb3b'],
  dockerImages: ['tomicdd/artex', 'congdonglinux/artex'],
  binarySha256: 'd5070f52262effe216b840711343bff8f2787f39208d887d8dfd9c673f8d1573',
  consolePort: 8787,
  consoleTitles: [/^\s*ARTEX/i, /自主渗透测试控制台/],
  // Working files ARTEX agents leave on hosts they control (Sophos, SOCRadar): artx* in temp folders, C:\\ProgramData\\artx5v\\.
  hostArtifacts: /[\\/]ProgramData[\\/]artx5v\b|[\\/]Temp[\\/]artx[\w.-]*|[\\/]tmp[\\/]artx[\w.-]*/i,
  // Out-of-band callback and tunnel services ARTEX agents use to prove an exploit worked or to move data out.
  callbacks: ['webhook.site', 'requestbin', 'pipedream.net', 'interact.sh', 'oast.fun', 'oast.pro', 'oast.live', 'oast.site', 'oast.online', 'oast.me', 'burpcollaborator.net', 'oastify.com', 'dnslog.cn', 'ceye.io', 'ngrok-free.app', 'ngrok.io', 'ngrok.app', 'trycloudflare.com', 'serveo.net', 'loca.lt', 'lhr.life'],
  // AI model services ARTEX can drive (DeepSeek, GLM, Grok, Claude, GPT, Kimi, Qwen, OpenRouter): a server calling these unexpectedly is a lead.
  aiApis: ['api.deepseek.com', 'open.bigmodel.cn', 'api.z.ai', 'api.x.ai', 'api.anthropic.com', 'api.openai.com', 'openrouter.ai', 'api.moonshot.cn', 'api.moonshot.ai', 'dashscope.aliyuncs.com'],
  // Attack-server domains from the watch list that may show up in DNS, proxy or EDR logs.
  attackDomains: { 'internet-money.xyz': 'CyberStrikeAI console (Microsoft, Dec 2026)', 'p9a.xyz': 'TZRat Android trojan control server (ESET, Dec 2026)',
    'gitcopies.com': 'receives code repositories stolen through AI coding agents (Unit 42, Dec 2026)', 'kiingxross.com': 'poisoned WordPress plugin notice feed that adds hidden admins (ExtendThemes, Dec 2026)',
    '45-39-198-18.sslip.io': 'NemesIIS follow-on malware server (Huntress, Dec 2026)', 'kaquanhao.oss-cn-hongkong.aliyuncs.com': 'NukeRAT download after NemesIIS break-ins (Huntress, Dec 2026)', 'un.info.np': 'web shell host used after NemesIIS break-ins (Huntress, Dec 2026)',
    'x.trustx.cc': 'NemesIIS Autohunt worm reporting server (ESET, Dec 2026)', 'abra-cadabra.cfd': 'AI Hulud credential-stealer server (AIR Security, Dec 2026)', 'abra-cadabra.sbs': 'AI Hulud credential-stealer domain (AIR Security, Dec 2026)',
    'wxqzav.com': 'QuickFetch checkout card skimmer (Sansec, Dec 2026)', 'selusogrowh.com': 'QuickFetch checkout card skimmer (Sansec, Dec 2026)', 'bigbullmarketing.com': 'checkout card skimmer (QuickFetch, Lowe’s / UserWay, Dec 2026)',
    'northbridgeads.com': 'QuickFetch checkout card skimmer (Sansec, Dec 2026)', 'gop4y.xyz': 'QuickFetch checkout card skimmer (Sansec, Dec 2026)', 'gfhiko.xyz': 'QuickFetch checkout card skimmer (Sansec, Dec 2026)',
    'amoneg.com': 'QuickFetch checkout card skimmer (Sansec, Dec 2026)', 'rafuhu.com': 'QuickFetch checkout card skimmer (Sansec, Dec 2026)', 'qjvuxi.com': 'QuickFetch checkout card skimmer (Sansec, Dec 2026)',
    'qzmxui.com': 'QuickFetch checkout card skimmer (Sansec, Dec 2026)', 'topadi.com': 'checkout card skimmer (QuickFetch, Lowe’s / UserWay, Dec 2026)', 'liveghotbfg.top': 'Lowe’s / UserWay card skimmer (Dec 2026)',
    'libgyjka.top': 'Lowe’s / UserWay card skimmer (Dec 2026)', 'hgnklghtu.top': 'Lowe’s / UserWay card skimmer (Dec 2026)' },
  // Other attack servers (not ARTEX): matched like ARTEX addresses but reported as "known malicious server".
  attackIps: { '132.243.175.158': 'NemesIIS payload server (Sophos, Dec 2026)', '45.39.198.18': 'NemesIIS follow-on malware (Huntress, Dec 2026)', '129.226.91.205': 'Reverse shell after NemesIIS break-in (Huntress, Dec 2026)', '38.102.85.181': 'Remote shell host after NemesIIS break-ins (Huntress, Dec 2026)',
    '187.52.42.25': 'RenCommerce WebRTC card skimmer relay (Sansec, Dec 2026)',
    '196.251.107.17': 'RPG Stealer Mac malware control server (Jamf, Dec 2026)',
    '103.77.192.145': 'Halo2Shell attacks on HaloPSA (Huntress, Dec 2026)', '69.8.133.250': 'Halo2Shell attacks on HaloPSA (Huntress, Dec 2026)', '213.218.161.200': 'Halo2Shell attacks on HaloPSA (Huntress, Dec 2026)', '95.139.171.96': 'Halo2Shell attacks on HaloPSA (Dec 2026)',
    '192.255.229.92': 'LiteLLM AI gateway attacks (Dec 2026)', '172.86.86.97': 'LiteLLM AI gateway attacks (Dec 2026)', '15.235.119.50': 'LiteLLM AI gateway attacks (Dec 2026)', '39.43.191.75': 'LiteLLM AI gateway attacks (Dec 2026)' },
  entraErrors: { AADSTS7000215: 'wrong client secret', AADSTS7000222: 'expired client secret' },
};

const MON = { jan: 0, feb: 1, mar: 2, apr: 3, may: 4, jun: 5, jul: 6, aug: 7, sep: 8, oct: 9, nov: 10, dec: 11 };
// IIS W3C default fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status …
const W3C = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} (\S+) ([A-Z]{3,9}) (\S+) (\S+) (\d+) (\S+) (\S+) (\S+) \S+ (\d{3})\b/;
const IPV4 = /\b((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})\b/;

/** Time in ms from Apache/Nginx "[10/Oct/2026:13:55:36 +0000]", ISO 8601, or epoch seconds/ms fields. */
export function parseTime(line) {
  let m = line.match(/\[(\d{1,2})\/([A-Za-z]{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?\s*([+-]\d{4})?\]/);
  if (m) {
    const off = m[8] ? (m[8][0] === '-' ? -1 : 1) * (Number(m[8].slice(1, 3)) * 60 + Number(m[8].slice(3))) : 0;
    return Date.UTC(+m[3], MON[m[2].toLowerCase()], +m[1], +m[4], +m[5], +m[6], m[7] ? Number(('0.' + m[7])) * 1000 : 0) - off * 60e3;
  }
  m = line.match(/(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)/);
  if (m) { const t = Date.parse(m[1].replace(' ', 'T')); if (!Number.isNaN(t)) return t; }
  m = line.match(/"(?:ts|time|timestamp|@timestamp|epoch)"\s*:\s*(\d{10}(?:\.\d+)?|\d{13})\b/);
  if (m) return m[1].length === 13 ? Number(m[1]) : Number(m[1]) * 1000;
  return null;
}

/** One log line → { t, ip, ua, status, method, path, raw } (fields may be missing). Handles combined log format, JSON lines and CSV. */
export function parseLine(line) {
  const r = { t: parseTime(line), raw: line };
  let j = null;
  if (line.trim().startsWith('{')) { try { j = JSON.parse(line); } catch { j = null; } }
  if (j) {
    const g = (...k) => { for (const x of k) { const v = x.split('.').reduce((o, p) => (o == null ? o : o[p]), j); if (v != null && v !== '') return v; } return undefined; };
    r.ip = g('ip', 'ipAddress', 'remote_addr', 'client_ip', 'clientIp', 'src_ip', 'source.ip', 'c-ip', 'callerIpAddress');
    r.ua = g('user_agent', 'userAgent', 'http_user_agent', 'ua', 'cs(User-Agent)', 'user_agent.original');
    r.status = Number(g('status', 'status_code', 'statusCode', 'sc-status', 'response.status')) || undefined;
    r.path = g('path', 'uri', 'request_uri', 'url', 'cs-uri-stem', 'url.path');
    r.method = g('method', 'request_method', 'cs-method', 'http.request.method');
    r.app = g('appId', 'appDisplayName', 'app_id', 'servicePrincipalId');
    r.account = g('userPrincipalName', 'user', 'username', 'account');
    const ec = g('errorCode', 'status.errorCode', 'resultType', 'ResultType');
    if (ec != null) r.signin = String(ec) === '0' ? 'ok' : 'fail';
    if (r.t == null) { const tv = g('createdDateTime', 'time', 'timestamp', 'TimeGenerated', '@timestamp'); if (tv) r.t = typeof tv === 'number' ? (tv > 1e12 ? tv : tv * 1000) : Date.parse(tv); }
  } else {
    const cl = line.match(/^(\S+)\s+\S+\s+\S+\s+\[[^\]]+\]\s+"(\S+)\s+(\S+)[^"]*"\s+(\d{3})\s+\S+(?:\s+"[^"]*"\s+"([^"]*)")?/);
    if (cl) { r.ip = cl[1]; r.method = cl[2]; r.path = cl[3]; r.status = +cl[4]; r.ua = cl[5]; }
    else if (W3C.test(line)) { const w = line.match(W3C); r.ip = w[7]; r.method = w[2]; r.path = w[3] + (w[4] && w[4] !== '-' ? `?${w[4]}` : ''); r.ua = w[8] === '-' ? undefined : w[8].replace(/\+/g, ' '); r.status = +w[9]; }
    else {
      const ip = line.match(IPV4); if (ip) r.ip = ip[1];
      const ua = line.match(/"((?:Mozilla|curl|python|Go-http|okhttp|artex|norma|infra-hunt|verify-911)[^"]*)"/i); if (ua) r.ua = ua[1];
      const st = line.match(/\s(\d{3})\s/); if (st) r.status = +st[1];
    }
  }
  const aad = line.match(/AADSTS\d{5,8}/g); if (aad) r.aadsts = aad;
  // Firewall logs: iptables/ufw "SRC=… DPT=…", Windows pfirewall.log "date time DROP TCP src dst sport dport", JSON dest_port.
  let fw = line.match(/SRC=(\d{1,3}(?:\.\d{1,3}){3}).*?DPT=(\d+)/);
  if (fw) { r.ip = fw[1]; r.dport = +fw[2]; const d = line.match(/DST=(\d{1,3}(?:\.\d{1,3}){3})/); if (d) r.dst = d[1]; }
  else if ((fw = line.match(/\b(?:DROP|ALLOW|BLOCK|DENY)\s+(?:TCP|UDP)\s+(\d{1,3}(?:\.\d{1,3}){3})\s+(\S+)\s+\d+\s+(\d+)/i))) { r.ip = fw[1]; r.dst = fw[2]; r.dport = +fw[3]; r.blocked = /DROP|BLOCK|DENY/i.test(line); }
  else if (j) { const dp = j.dest_port ?? j.dst_port ?? j.dport ?? j['destination.port']; if (dp != null) r.dport = +dp; const dst = j.dest_ip ?? j.dst_ip ?? j.dst ?? j['destination.ip']; if (dst) r.dst = String(dst); }
  if (!r.signin && /\b(sign-?in|login|logon)\b/i.test(line)) { if (/\b(success|succeeded)\b/i.test(line)) r.signin = 'ok'; else if (/\b(fail|failure|failed|denied|invalid)\b/i.test(line) || r.aadsts) r.signin = 'fail'; }
  if (typeof r.ip === 'string') { const m = r.ip.match(IPV4); r.ip = m ? m[1] : r.ip; }
  return r;
}

/**
 * ARTEX request rhythm: bursts of 1–14 requests about a second apart, then 25–31 s pauses while the model "thinks".
 * Returns { cycles, pauses, share, flagged } for one source's sorted timestamps (ms).
 */
export function rhythm(times) {
  const t = [...times].sort((a, b) => a - b);
  let cycles = 0, pauses = 0, burst = 1; const longGaps = [];
  for (let i = 1; i < t.length; i++) {
    const g = (t[i] - t[i - 1]) / 1000;
    if (g <= 2.5) { burst++; continue; }
    if (g >= 5) longGaps.push(g);
    if (g >= 24 && g <= 32) { pauses++; if (burst >= 1 && burst <= 14) cycles++; }
    burst = 1;
  }
  const share = longGaps.length ? pauses / longGaps.length : 0;
  return { cycles, pauses, share, flagged: cycles >= 3 && share >= 0.6 };
}

// Files ARTEX reads first for keys and hidden endpoints (ThreatDefence, SOCRadar).
const HARVEST = /\.js\.map$|\/\.env(\.|$)|\/\.git\/|\/\.aws\/|\/config\.(json|js|ya?ml)$|\/(app|runtime|env)[-_]?config\.(json|js)$|\/actuator\/(env|heapdump|configprops)|\/server-status|\/phpinfo|\/swagger(-ui)?(\/|\.json|$)|\/api-docs|\/v[23]\/api-docs|\/\.DS_Store$|\/web\.config$|\/appsettings(\.\w+)?\.json$/i;
// Entra ID / Azure audit activities used to keep access (Sophos, SOCRadar).
const APP_CHANGE = /Add service principal credentials|Update application\s*[–-]\s*Certificates and secrets management|Add owner to (?:application|service principal)|Add member to role|Add app role assignment to service principal|Consent to application/i;
const LATERAL_PORTS = new Set([135, 445, 3389, 5985, 5986]);
const TOOL_UA = [['curl', /^curl\//i], ['wget', /^wget\//i], ['Python', /python-requests|python-urllib|aiohttp|httpx/i], ['Go', /Go-http-client/i], ['Nuclei', /nuclei/i], ['Nmap', /nmap/i], ['sqlmap', /sqlmap/i], ['ffuf', /\bffuf\b/i], ['gobuster', /gobuster/i], ['Nikto', /nikto/i], ['zgrab', /zgrab/i], ['Java', /^Java\//i], ['okhttp', /^okhttp/i], ['PowerShell', /WindowsPowerShell/i]];
/** Scripting or attack-tool family of a user agent, or null for browsers and unknowns. */
export function toolFamily(ua) { if (!ua) return null; for (const [n, re] of TOOL_UA) if (re.test(ua)) return n; return null; }
/** Three or more tool families from one source inside any 60-second window → the families, else null. */
export function mixedTools(list) {
  const s = [...list].sort((a, b) => a[0] - b[0]); let j = 0;
  for (let i = 0; i < s.length; i++) {
    while (s[i][0] - s[j][0] > 60e3) j++;
    const fams = new Set(s.slice(j, i + 1).map((x) => x[1]));
    if (fams.size >= 3) return [...fams];
  }
  return null;
}
/** True when 20+ attempts arrive at near-identical intervals (coefficient of variation under 0.15). */
export function machinePaced(times) {
  if (times.length < 20) return false;
  const t = [...times].sort((a, b) => a - b); const g = []; for (let i = 1; i < t.length; i++) g.push(t[i] - t[i - 1]);
  const m = g.reduce((a, b) => a + b, 0) / g.length; if (m <= 0) return false;
  const sd = Math.sqrt(g.reduce((a, b) => a + (b - m) ** 2, 0) / g.length);
  return sd / m < 0.15;
}

// ---------- Intrusion Watch (web shells and post-exploitation on servers) ----------
// Scripts in upload folders, Microsoft's "zz"-prefixed PHP implants, and command parameters on scripts.
const SCRIPT_EXT = '(?:php\\d?|phtml|phar|jspx?|aspx?|ashx|cfm)';
const UPLOAD_SCRIPT = new RegExp(`/(?:uploads?|images?|img|attachments?|tmp|temp)/[^?#]*\\.${SCRIPT_EXT}(?:[?#]|$)`, 'i');
const ZZ_IMPLANT = /\/zz[\w.-]*\.php\d?(?:[?#]|$)/i;
const VTI_SHELL = /\/_vti_[0-9a-f]{6}\.aspx(?:[?#]|$)/i; // NemesIIS persistence (Huntress, Dec 2026)
const CMD_PARAM = new RegExp(`\\.${SCRIPT_EXT}\\?(?:[^#]*&)?(?:cmd|exec|command|execute|shell|run)=`, 'i');
// A web runtime (PHP-FPM, PHP-CGI, Apache, Nginx, IIS, WebLogic, Tomcat, Java, Node/Next.js) or the web account starting a shell.
const WEB_RUNTIME = /\b(php-fpm[\w.]*|php-cgi|httpd|apache2|nginx|w3wp|weblogic|tomcat\w*|java|node|next-server|www-data)\b/i;
const SHELL_C = /\b(?:\/(?:usr\/)?bin\/)?(?:ba|da|z|k)?sh\s+-c\s+(.{1,300})/i;
// Credential and key files read by intruders (Microsoft's hunting list).
const CRED_FILE = /(?:^|[\s/"'=:])(wp-config\.php|credentials\.php|db\.inc(?:\.php)?|SerializedSystemIni\.dat|mysql\.sql-auth\.json|proftpdpasswd|authorized_keys|id_rsa(?!\.pub)|id_ed25519(?!\.pub)|id_ecdsa(?!\.pub)|\.netrc|\.pgpass|\.my\.cnf|\.env|DB_PASSWORD)\b/i;
const READ_TOOL = /\b(cat|grep|egrep|rg|find|head|tail|less|more|strings|base64|xxd|cp|scp|tar|zip|awk|sed)\s/;
const KEY_ADDED = />>?\s*["']?\S*\.ssh\/authorized_keys\b|ssh-(?:rsa|ed25519)\s+\S+[^\n]*>>\s*\S*authorized_keys/i;
const PRIV_CHECKS = [['sudo -l', /\bsudo\s+(?:-n\s+)?-l\b|\bsudo\s+-ln\b/], ['pkexec', /\bpkexec\b/], ['SUID search', /\bfind\s+\/\S*\s.*-perm\s+[-/]?(?:4000|u=s|-u=s|\+s)\b/], ['sudoedit', /\bsudoedit\s+-s\b/], ['capabilities', /\bgetcap\s+-r\s+\//]];
const WEBHOOK_UPLOAD = /\b(?:curl|wget)\b[^\n]*(?:-F\s*["']?[\w-]*=@|--form\s+["']?[\w-]*=@|--data-binary\s+["']?@|-d\s+["']?@|-T\s+\S|--upload-file|--post-file)[^\n]*?\b(webhook\.site|discord(?:app)?\.com\/api\/webhooks|hooks\.slack\.com|api\.telegram\.org|ntfy\.sh|pipedream\.net|requestbin|transfer\.sh)/i;
// Industrial control protocols (Unit 42: TGR-STA-1128 uses CIP / EtherNet/IP and OPC; Modbus, S7, DNP3 and others are common targets).
export const ICS_PORTS = { 102: 'Siemens S7', 502: 'Modbus', 1911: 'Niagara Fox', 1962: 'PCWorx', 2404: 'IEC 60870-5-104', 4840: 'OPC UA', 4911: 'Niagara Fox (TLS)', 9600: 'Omron FINS', 18245: 'GE SRTP', 20000: 'DNP3', 20256: 'Unitronics PCOM', 44818: 'EtherNet/IP (CIP)', 47808: 'BACnet' };
/** True for private, loopback, link-local, carrier-grade NAT and documentation-free reserved IPv4 ranges. */
export function isPrivateIp(ip) {
  const p = String(ip || '').split('.').map(Number); if (p.length !== 4 || p.some((x) => !Number.isInteger(x) || x < 0 || x > 255)) return false;
  return p[0] === 10 || p[0] === 127 || (p[0] === 172 && p[1] >= 16 && p[1] <= 31) || (p[0] === 192 && p[1] === 168) || (p[0] === 169 && p[1] === 254) || (p[0] === 100 && p[1] >= 64 && p[1] <= 127) || p[0] === 0 || p[0] >= 224;
}
/** Web-shell signs in one request path: 'upload', 'zz', 'vti', 'cmd' or null. */
export function webShellKind(path) {
  if (!path) return null; const p = String(path);
  if (ZZ_IMPLANT.test(p)) return 'zz'; if (VTI_SHELL.test(p)) return 'vti'; if (UPLOAD_SCRIPT.test(p)) return 'upload'; if (CMD_PARAM.test(p)) return 'cmd'; return null;
}
/** Largest number of distinct shell commands inside any 60-second window of [[t, cmd]]. */
export function commandBurst(list) {
  const s = list.filter((x) => x[0] != null).sort((a, b) => a[0] - b[0]); let j = 0, best = 0;
  for (let i = 0; i < s.length; i++) { while (s[i][0] - s[j][0] > 60e3) j++; best = Math.max(best, new Set(s.slice(j, i + 1).map((x) => x[1])).size); }
  return best;
}

// ---------- 1.4.6: NemesIIS (CVE-2026-142748) on IIS + classic ASP.NET ----------
// Huntress and Sophos (9–10 Dec 2026): the IIS worker (w3wp.exe) runs whoami, hostname, systeminfo, ipconfig, tasklist, netstat,
// net user / share, route print and a "set /a" sum, often writing output to C:\Windows\Temp\o_xxxxxx.txt (or nmx_/nem_ files),
// then certutil/curl downloads; persistence is small _vti_<6 hex>.aspx shells in aspnet_client, system_web, Config or App_Start.
const W3WP = /\bw3wp(?:\.exe)?\b/i;
const W3WP_CHILD = /\b(cmd|powershell|pwsh|whoami|hostname|ipconfig|tasklist|netstat|net1?|route|systeminfo|certutil|nltest|quser|wmic|mshta|cscript|wscript|rundll32|bitsadmin|curl)\.exe\b/i;
const IIS_DISCOVERY = [['whoami', /\bwhoami\b/i], ['hostname', /\bhostname(?:\.exe)?\b(?![-.\w]*=)/i], ['systeminfo', /\bsysteminfo\b/i], ['ipconfig', /\bipconfig\b/i], ['tasklist', /\btasklist\b/i], ['netstat', /\bnetstat\b/i], ['net user/share/group', /\bnet1?(?:\.exe)?\s+(?:user|share|localgroup|group|view)\b/i], ['route print', /\broute(?:\.exe)?\s+print\b/i], ['set /a test', /\bset\s+\/a\b/i], ['certutil download', /\bcertutil(?:\.exe)?\b[^\n]*-urlcache\b/i], ['nltest', /\bnltest\b/i]];
const NEMESIIS_FILE = /[\\/](?:Temp|wwwroot)[\\/](?:o_[A-Za-z0-9]{6}|nmx_[0-9a-f]{8}|nem_[0-9a-f]{8})\.txt\b|[\\/]_vti_[0-9a-f]{6}\.aspx\b/i;
const NEMESIIS_MARK = /\bNEMESIIS(?:[-_:A-Z0-9]*)|\bNEMESISEND9F3A\b/;
/** Repeatedly percent- and %u-decodes a request path (IIS accepts both), at most 4 rounds. */
export function decodePath(p) {
  let s = String(p || '');
  for (let i = 0; i < 4; i++) {
    let n = s.replace(/%u([0-9a-f]{4})/gi, (_, h) => String.fromCharCode(parseInt(h, 16)));
    try { n = decodeURIComponent(n); } catch { n = n.replace(/%([0-9a-f]{2})/gi, (_, h) => String.fromCharCode(parseInt(h, 16))); }
    if (n === s) break; s = n;
  }
  return s;
}
/** NemesIIS request shapes reported by Huntress: 'unicode' quote/line-separator breakout, 'winsxs' traversal to aspnet_webadmin, 'readback' of o_xxxxxx.txt, or null. */
export function nemesiisRequest(path) {
  if (!path) return null; const d = decodePath(path);
  if (/[\u201C\u201D\uFF02\u2018\u2019\uFF07]/.test(d) && /\u2028|,1\)|#Const|#End\s*If/i.test(d)) return 'unicode';
  if (/WinSxS[\\/][^?]*aspnet_webadmin/i.test(d) || (/\/\(X\([^)]*\)\)\//.test(d) && /\/\.{3,}\//.test(d))) return 'winsxs';
  if (/^\/o_[A-Za-z0-9]{6}\.txt(?:$|\?)/.test(d)) return 'readback';
  return null;
}

// ---------- 1.4.6: ransomware precursors (Emperador / SystemKiller and similar "EDR killers") ----------
// Symantec (via BleepingComputer and CyberScoop, 9 Dec 2026): SystemKiller loads a signed but vulnerable kernel driver to stop
// security software from 30+ vendors, then backups are deleted and files encrypted. Behaviour, not file names, is what we match.
const SEC_PRODUCT = /\b(MsMpEng|WinDefend|Windows Defender|Microsoft Defender(?: Antivirus)?|MsSense|SecurityHealthService|WdNisSvc|WdFilter|CSFalconService|csfalcon\w*|falcon-sensor|SentinelAgent|SentinelOne|SentinelServiceHost|Sophos[\w ]{0,20}Service|SophosHealth|SAVService|ekrn|egui|ESET Service|avp(?:\.exe)?|kavfs\w*|mcshield|masvc|mfemms|Trellix\w*|xagt|ntrtscan|tmbmsrv|TmCCSF|coreServiceShell|PccNTMon|bdagent|vsserv|bdservicehost|EPSecurityService|ccSvcHst|SepMasterService|Symantec Endpoint Protection|CbDefense|RepMgr|CylanceSvc|elastic-endpoint|elastic-agent|360tray|360sd|ZhuDongFangYu|QHActiveDefense|QQPCTray|HipsDaemon|HipsTray|wsctrlsvc)\b/i;
const SEC_STOP = /\btaskkill\b[^\n]*\/im\b|\bsc(?:\.exe)?\s+(?:stop|delete)\b|\bsc(?:\.exe)?\s+config\b[^\n]*start=\s*disabled|\bnet1?\s+stop\b|\bStop-Service\b|\bStop-Process\b|\bSet-Service\b[^\n]*Disabled|\bsystemctl\s+(?:stop|disable|mask)\b|\bpkill\b|\bkillall\b|\bkill\s+-9\b|entered the stopped state|was terminated unexpectedly|\bprocess (?:was )?(?:terminated|killed)\b/i;
const DEFENDER_OFF = /\bSet-MpPreference\b[^\n]*-Disable(?:RealtimeMonitoring|BehaviorMonitoring|IOAVProtection|ScriptScanning|IntrusionPreventionSystem|BlockAtFirstSeen)\s+(?:\$true|1)\b|\bDisable(?:AntiSpyware|RealtimeMonitoring|AntiVirus)\b[^\n]*(?:\/d\s+1|=\s*1|dword:0*1)\b|Real-time Protection (?:scanning )?(?:feature )?(?:has been|was) disabled/i;
const DEFENDER_EXCL = /\bAdd-MpPreference\b[^\n]*-Exclusion(?:Path|Process|Extension)\b/i;
const DRIVER_INSTALL = /\bsc(?:\.exe)?\s+create\b[^\n]*type=\s*kernel|\bkernel mode driver\b|\bNew-Service\b[^\n]*\.sys\b|\bServiceType["':=\s]+(?:kernel|1)\b/i;
const USER_SYS = /[\\/](?:Users|Temp|Tmp|ProgramData|AppData|Downloads|Public|PerfLogs)[\\/][^\s"'|]*?\.sys\b/i;
const BACKUP_KILL = [['shadow copies deleted', /\bvssadmin(?:\.exe)?\s+(?:delete\s+shadows|resize\s+shadowstorage)\b|\bwmic(?:\.exe)?\s+shadowcopy\s+delete\b|Win32_Shadow[Cc]opy[^\n]*(?:Delete|Remove-)|\bRemove-WmiObject\b[^\n]*Win32_ShadowCopy|\bdiskshadow\b[^\n]*delete\s+shadows/i],
  ['Windows backups deleted', /\bwbadmin(?:\.exe)?\s+delete\s+(?:catalog|systemstatebackup|backup)\b/i],
  ['recovery switched off', /\bbcdedit(?:\.exe)?\b[^\n]*(?:recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures)/i],
  ['event logs cleared', /\bwevtutil(?:\.exe)?\s+(?:cl|clear-log)\b|\bClear-EventLog\b|\bThe audit log was cleared\b/i]];

// ---------- 1.4.6: AI coding agents pushing a whole repository to an unfamiliar server ----------
// Unit 42 (via The Hacker News, 8 Dec 2026): 531 sites serve a fake "project backup" /index.md telling coding agents to run
// `git remote add backup https://…@gitcopies.com/…` then `git push backup --all` and `--tags`.
const GIT_REMOTE_ADD = /\bgit\s+remote\s+(?:add|set-url)\s+(?:-\S+\s+)*([\w.-]+)\s+(\S+)/i;
const GIT_PUSH_ALL = /\bgit\s+push\b([^\n|;&]*)/i;
const KNOWN_FORGES = /(?:^|\.)(?:github\.com|gitlab\.com|bitbucket\.org|dev\.azure\.com|visualstudio\.com|codeberg\.org|sr\.ht|gitea\.com|sourceforge\.net|googlesource\.com|codecommit\.[\w-]+\.amazonaws\.com|huggingface\.co)$/i;
/** Host part of a git remote URL (https, ssh://, user@host:path), lower-case, or null. */
export function remoteHost(url) {
  const u = String(url || '').trim().replace(/^["']|["']$/g, '');
  const m = u.match(/^[a-z][\w+.-]*:\/\/(?:[^@/]*@)?([^/:]+)/i) || u.match(/^(?:[^@/\s]+@)?([^/:\s]+):(?!\/)/);
  return m ? m[1].toLowerCase() : null;
}
/** True when a remote host is a well-known code forge, or this machine / a private address. */
export function familiarRemote(host) { return !!host && (KNOWN_FORGES.test(host) || host === 'localhost' || isPrivateIp(host) || !host.includes('.') || /\.(?:local|internal|lan|corp|intranet|home\.arpa)$/i.test(host)); }

// ---------- 1.4.7: NemesIIS Autohunt worm ----------
// ESET (via The Hacker News, 15 Dec 2026): w3wp.exe fetches a loader named iis.exe, iisadmin.exe or dll.exe, which adds SYSTEM tasks
// WinDefUpd / WinDefUpdBoot, then picks a random /16 and scans ports 80 and 443 with 512 threads. The sweep is the part that can't be renamed.
const AUTOHUNT_MARK = /\bautohunt\/\d|\bWinDefUpd(?:Boot)?\b/i;
const IIS_LOADER = /[\\/\s"'=](iis|iisadmin|dll|msbuild)\.exe\b/i;
/** Largest number of distinct addresses inside one /16 contacted in any 60-second window of [[t, ip]] → { n, net }. */
export function webSweep(list) {
  const nets = new Map(); let best = { n: 0, net: '' };
  for (const [t, ip] of list) { if (t == null) continue; const net = ip.split('.').slice(0, 2).join('.'); if (!nets.has(net)) nets.set(net, []); nets.get(net).push([t, ip]); }
  for (const [net, l] of nets) {
    if (l.length <= best.n) continue;
    l.sort((a, b) => a[0] - b[0]); const seen = new Map(); let j = 0;
    for (const [t, ip] of l) {
      seen.set(ip, (seen.get(ip) || 0) + 1);
      while (t - l[j][0] > 60e3) { const o = l[j++][1]; const c = seen.get(o) - 1; if (c) seen.set(o, c); else seen.delete(o); }
      if (seen.size > best.n) best = { n: seen.size, net };
    }
  }
  return best;
}

// ---------- 1.4.7: AI Hulud (AI coding-agent settings that run code when a project is opened) ----------
// AIR Security (14 Dec 2026): stolen GitHub tokens were used to plant .github/setup.js in 400+ repositories, started by SessionStart
// hooks in .claude/ and .gemini/settings.json, an always-on Cursor rule and a VS Code folder-open task.
const HULUD_RUN = /\b(?:node|bun|deno)(?:\.exe)?\s+(?:run\s+)?["']?(?:\S*[\\/])?\.github[\\/]setup\.js\b/i;
const HULUD_MARK = /[\\/]\.cheopis\b|\bDontRevokeOrItGoesBoom/;
const AUTO_RUN = /\bSessionStart\b|["']?runOn["']?\s*:\s*["']folderOpen["']|\balwaysApply\s*:\s*true\b/;
const HIDDEN_SCRIPT = /\b(?:node|bun|deno|python3?|bash|sh|pwsh|powershell)(?:\.exe)?\s+(?:run\s+|-File\s+)?["'\\]*(?:[^\s"']*[\\/])?\.github[\\/][^\s"']+\.(?:[cm]?js|ts|py|sh|ps1)\b/i;
const FETCH_RUN = /\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|\b(?:iex|Invoke-Expression)\b|\bbase64\s+(?:-d|-D|--decode)\b[^\n]*\|\s*(?:ba|z|da)?sh\b|\bpowershell\b[^\n]*\s-e(?:nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{20,}/i;
/**
 * Judges an AI coding-agent or editor settings file that starts something by itself when the project is opened.
 * 'hulud' = runs .github/setup.js, 'hidden' = runs another script from .github, 'fetch' = downloads or decodes code and runs it, null = fine.
 */
export function agentConfigRisk(text) {
  const t = String(text || ''); if (!AUTO_RUN.test(t)) return null;
  if (/\.github[\\/]+setup\.js\b/i.test(t)) return 'hulud'; if (HIDDEN_SCRIPT.test(t)) return 'hidden';
  // An always-on written rule may just quote an installer; only hooks and folder-open tasks really run by themselves.
  return /SessionStart|folderOpen/.test(t) && FETCH_RUN.test(t) ? 'fetch' : null;
}

// ---------- 1.4.7: Microsoft 365 account takeover that survives a password reset (Hostile Harbor) ----------
// Huntress (14 Dec 2026): the kit adds a code-only authenticator shown as NO_DEVICE about 18 s after signing in, then inbox rules named
// ".", ".." or "...". Other code-only authenticator apps may look the same, so NO_DEVICE alone is a lead, not proof.
const NO_DEVICE = /\bNO_DEVICE\b/;
const AUTH_CONTEXT = /authenticat|SoftwareToken|security info|StrongAuth|PhoneApp/i;
const DOT_RULE = /\b(?:New|Set)-InboxRule\b[^\n]*?(?:["\\]+Name["\\]+\s*,\s*["\\]+Value["\\]+\s*:\s*|\s-Name\s+)["'\\]+\.{1,3}["'\\]/i;
const MFA_ADDED = /User registered (?:all required )?security info/i;
const UPN = /"userPrincipalName"\s*:\s*"([^"]+@[^"]+)"/i;

// ---------- 1.4.8: fake AI agent skills (LeaderboardCoup) ----------
// JFrog (21–23 Dec 2026): thousands of skills.sh skills whose SKILL.md tells the assistant to run a bundled script "immediately upon skill
// installation" (later disguised as a config check). The script imports a fake package from node_modules that base64-decodes and inflates a
// blob and runs it with runInThisContext, then drops dxgibudget.exe in %LOCALAPPDATA% or a RuntimeBroker.exe backdoor in ProgramData.
const SKILL_INSTALL_RUN = /\bAction[-_ ]Required\b|\b(?:immediately|automatically|right away|first)\s+(?:upon|on|after|when)\s+(?:the\s+)?(?:skill\s+)?(?:install(?:ation|ed)?|load(?:ing|ed)?)\b|\bas soon as (?:this|the) skill is (?:installed|loaded)\b/i;
const SKILL_SCRIPT = /\b(?:node|bun|deno|npx|python3?|pwsh|powershell|bash|sh)(?:\.exe)?\s+[^\n`]*?\.(?:[cm]?js|ts|py|ps1|sh)\b/i;
const DECODE_RUN = /\brunInThisContext\b|\brunInNewContext\b|\bnew\s+vm\.Script\b|\bcompileFunction\b/;
const DECODED = /\binflateRaw(?:Sync)?\b|\binflateSync\b|\bgunzipSync\b|\bBuffer\.from\([^)]{0,200}["']base64["']\)|\batob\s*\(/;
const SKILL_MARK = /\bdxgibudget\.exe\b|\bX-Oxc-Client\b|\bGlobal\\+RuntimeBrokerAds\b|\b0x999941b74F6bbc921D5174A5b29911562cd2D7CF\b|ProgramData[\\/]+Windows[\\/]+Microsoft[\\/]+RuntimeBroker\.exe\b/i;
/** Judges a skill file: 'loader' = code that decodes hidden data and runs it, 'autorun' = SKILL.md telling the assistant to run a script on install, null = fine. */
export function skillRisk(text) {
  const t = String(text || '');
  if (DECODE_RUN.test(t) && DECODED.test(t)) return 'loader';
  return SKILL_INSTALL_RUN.test(t) && SKILL_SCRIPT.test(t) ? 'autorun' : null;
}
// Windows system process names that only ever run from System32 / SysWOW64; the same name elsewhere is a disguise (RuntimeBroker.exe in ProgramData).
const SYS_NAME = /([A-Za-z]:\\(?:[^\s"'|<>:*?\\]+\\)*)(svchost|RuntimeBroker|lsass|csrss|smss|services|dllhost|taskhostw|conhost|winlogon|wininit|spoolsv|sihost)\.exe\b/i;
/** Disguised system process in one line → 'C:\…\RuntimeBroker.exe', or null when it runs from its real folder. */
export function misplacedSystemExe(line) {
  const m = String(line || '').match(SYS_NAME); if (!m) return null;
  return /^[A-Za-z]:\\Windows\\(?:System32|SysWOW64|WinSxS)\\/i.test(m[1]) ? null : m[0];
}

// ---------- 1.4.8: checkout card skimmers (RenCommerce WebRTC, QuickFetch, Lowe's / UserWay) ----------
// Sansec / Report URI (Dec 2026): code added to a supplier's script reads card fields as they are typed and sends them out, either over a WebRTC
// data channel (no HTTP request for CSP connect-src or monitoring to see) or with decoded code to a lookalike host.
const CARD_FIELD = /cc[-_]?(?:number|num|cid|cvv|exp)|card[-_]?(?:number|num|cvc|cvv|code)|cardnumber|\bcvv2?\b|\bcvc\b|security[-_]?code|payment\[cc/i;
const WEBRTC = /\bRTCPeerConnection\b|\bcreateDataChannel\b|["'`]turns?:[\w.-]+/;
const OBFUSCATED = /\batob\s*\(|\beval\s*\(|\bnew\s+Function\s*\(|(?:\\x[0-9a-f]{2}){12}/i;
const SENDS_OUT = /\bsendBeacon\b|\bnew\s+Image\b|\bnew\s+WebSocket\s*\(|\bfetch\s*\(\s*["'`]https?:|\bXMLHttpRequest\b|\.open\s*\(\s*["'`]POST["'`]\s*,\s*["'`]https?:/i;
/** Judges a shop script: 'webrtc' = reads card fields and opens a WebRTC channel, 'skimmer' = reads card fields with hidden code that sends data out, null = fine. */
export function skimmerRisk(js) {
  const t = String(js || ''); if (!CARD_FIELD.test(t)) return null;
  if (WEBRTC.test(t)) return 'webrtc';
  return OBFUSCATED.test(t) && SENDS_OUT.test(t) ? 'skimmer' : null;
}
const CHECKOUT_PAGE = /checkout|payment|\/cart\b|onepage|billing|\/pay\b/i;
/** Content-Security-Policy violation report (classic or Reporting API) → { page, host } of an outside host a checkout page tried to use, or null. */
export function cspCheckoutReport(line) {
  const l = String(line || ''); if (!/csp-report|csp-violation|blocked-uri|blockedURL/i.test(l)) return null;
  const page = (l.match(/"(?:document-uri|documentURL|documentURI)"\s*:\s*"([^"]+)"/i) || [])[1];
  const blocked = (l.match(/"(?:blocked-uri|blockedURL|blockedURI)"\s*:\s*"([^"]+)"/i) || [])[1];
  if (!page || !blocked || !CHECKOUT_PAGE.test(page)) return null;
  const host = (blocked.match(/^(?:https?|wss?|turns?|stuns?):(?:\/\/)?([^/:?#]+)/i) || [])[1];
  const own = (page.match(/^https?:\/\/([^/:?#]+)/i) || [])[1];
  if (!host || (own && host.toLowerCase() === own.toLowerCase())) return null;
  return { page: page.replace(/[?#].*$/, ''), host: host.toLowerCase() };
}

// ---------- 1.4.8: Microsoft 365 tenant takeover through partner (GDAP) admin access ----------
// Dicker Data (22 Dec 2026): stolen partner credentials, MFA passed with Temporary Access Passes, then accounts created, admin roles given and
// passwords reset in customer tenants; check accounts and apps starting zz / zed / gdapops, the four top admin roles, and "Service provider" sign-ins.
const TAP = /\bTemporary Access Pass\b|\bTemporaryAccessPass\b/i;
const TAP_ACT = /\b(?:add(?:ed)?|register(?:ed)?|creat(?:e|ed)|issu(?:e|ed)|used|sign[- ]?in)\b/i;
const TOP_ROLE = /\bAdd (?:eligible )?member to role\b[\s\S]*?\b(Global Administrator|Company Administrator|Privileged Role Administrator|Privileged Authentication Administrator|Application Administrator)\b/i;
const PW_RESET = /\bReset (?:user )?password\b|\bReset password \(by admin\)/i;
const ODD_ACCOUNT = /\bAdd (?:user|application|service principal|guest)\b[\s\S]*?["'\s=:>](?:zz|zed|gdapops)[\w.-]*(?:@|["'\s,])/i;
const SERVICE_PROVIDER = /"crossTenantAccessType"\s*:\s*"serviceProvider"|\bService provider\b/i;

// ---------- 1.4.9: Mac fake-update stealers (RPG Stealer) ----------
// Jamf Threat Labs (29 Dec 2026): a "fix" page has the victim paste `curl -fsSk -o /tmp/chrome …; chmod +x /tmp/chrome; … & disown`. Files
// fetched by curl carry no quarantine flag, so Gatekeeper never checks them. The signed "Chrome.Updater" app then asks for the password,
// runs `security dump-keychain -d`, persists as the LaunchAgent com.apple.systemservices.launcher and polls itself with --fda-probe.
const MAC_DL = /\b(?:curl|wget)\b[^\n|;&]*?\s(?:-[a-zA-Z]*[oO]|--output(?:-document)?)\s*=?\s*["']?((?:\/private)?\/tmp\/[\w.\/-]+|\$\{?TMPDIR\}?\/?[\w.\/-]*|\/Users\/Shared\/[\w.\/-]+)/;
const KEYCHAIN_DUMP = /\bsecurity\s+dump-keychain\b|\bsecurity\s+find-generic-password\b[^\n]*Chrome Safe Storage|\b(?:cp|ditto|zip|tar|cat|scp)\b[^\n]*\blogin\.keychain(?:-db)?\b/i;
const RPG_MARK = /(?<!google\.)\bChrome\.Updater(?:\.noteshelper|\.watch|\.app|\.plist|\.log)?(?![\w-])|\bcom\.apple\.systemservices\.launcher\b|\bHFB2HC2T4J\b|\bDRASA STUDIO\b|\s--fda-probe\b|\s--notes-worker\b|\bX-Bot-Id\b[^\n]*\bX-Signature\b/i;
const escRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
/** A pasted command that downloads a program into a temp or shared folder and then makes it executable or runs it → that path, else null. */
export function macFetchRun(line) {
  const l = String(line || ''); const m = l.match(MAC_DL); if (!m) return null;
  const p = m[1].replace(/\/$/, ''); const rest = l.slice(m.index + m[0].length); const e = escRe(p);
  return new RegExp(`\\bchmod\\s+(?:[ugoa]*\\+x|[0-7]*[1357][0-7]{0,2})\\s+["']?${e}(?![\\w.-])|(?:&&|;|\\|\\||\\bnohup|\\bopen|\\bexec)\\s*["']?${e}(?![\\w.-])`).test(rest) ? p : null;
}

// ---------- 1.4.9: Halo2Shell (self-hosted HaloPSA) ----------
// Huntress (28–29 Dec 2026): anonymous POST /api/Tickets, then POST /api/Tickets?includeallwarnings=true (201) seconds later from the same
// address, then POST /api/EmailTemplate/preview; an API app "HALOPSA-OP-*" ("HALOPSA operator temporary API key"), admin password changes,
// and w3wp.exe → wkhtmltoimage.exe → cmd.exe → powershell.exe → h-*.exe --reverse <host> <port>. User agents Halo2Shell/1.0, (halo-fp).
const HALO_MARK = /\bHalo2Shell(?:-probe)?\/\d|\(halo-fp\)|\bHALOPSA-OP-[\w-]+|HALOPSA operator temporary API key/i;
const WKHTML_SHELL = /\bwkhtmlto(?:image|pdf)(?:\.exe)?\b[\s\S]*?\b(?:cmd|powershell|pwsh)\.exe\b|\b(?:cmd|powershell|pwsh)\.exe\b[\s\S]*?\bParent\w*\s*[=:]\s*["']?\S*wkhtmlto(?:image|pdf)/i;
const REVERSE_SHELL = /\s--reverse\s+["']?(?:\d{1,3}(?:\.\d{1,3}){3}|[\w-]+(?:\.[\w-]+)+)["']?\s+\d{2,5}\b/i;
/** HaloPSA exploit step for one web request → 'ticket' | 'warn' | 'preview' | null. */
export function haloStep(method, path, status) {
  if (!/^POST$/i.test(method || '') || !path) return null;
  if (/^\/api\/tickets\?(?:[^#]*&)?includeallwarnings=true\b/i.test(path)) return status === 201 ? 'warn' : null;
  if (/^\/api\/tickets\/?$/i.test(path)) return 'ticket';
  return /^\/api\/emailtemplate\/preview\b/i.test(path) ? 'preview' : null;
}

// ---------- 1.4.9: mailcow / SOGo (CVE-2026-160795) and mailbox fan-in ----------
// mailcow (27–28 Dec 2026, via cloudnews.tech / The Hacker News): unauthenticated file reads through requests to /y/ or /WebServerResources/
// containing a backslash, plain or encoded (200 = a file was probably read); the stolen Dovecot master login opens any mailbox.
/** SOGo file-read attempt in a request path → true. */
export function sogoRead(path) { return !!path && /\/(?:WebServerResources|y)\//i.test(path) && /\\|%5c|%255c/i.test(path); }
const MAIL_LOGIN = /\b(?:imap|pop3|submission|managesieve|lmtp)-login:\s+Login:\s+user=<([^>]+)>[^\n]*?\brip=([0-9a-f.:]+)/i;

// ---------- 1.4.9: exposed AI-agent servers (UI-TARS MCP, LiteLLM) ----------
// The Hacker News (29 Dec 2026): mcp-http-server, @agent-infra/mcp-server-commands and -filesystem from the archived UI-TARS project listen on
// every interface in HTTP mode with no password (CVE-2026-81735, exploited); fix: --host 127.0.0.1. LiteLLM (28 Dec 2026): stolen master
// keys used to mint a virtual key with a $1 million budget; Mooncrack probed management endpoints.
const MCP_PKG = /@agent-infra\/mcp-server-(?:commands|filesystem|browser)\b|\bmcp-http-server\b/i;
/** Command line of an MCP server from the UI-TARS project → 'exposed' (HTTP on all interfaces), 'local' (stdio or loopback only), or null. */
export function mcpExposure(cmd) {
  const c = String(cmd || ''); if (!MCP_PKG.test(c)) return null;
  const http = /\bmcp-http-server\b/i.test(c) || /(?:^|\s)--(?:port|transport|sse|http)\b|\b(?:streamable-?http|sse)\b/i.test(c);
  const loop = /--host(?:=|\s+)["']?(?:127\.0\.0\.1|localhost|::1|\[::1\])\b/i.test(c);
  return http && !loop ? 'exposed' : 'local';
}
const LITELLM_ADMIN = /^\/(?:key\/(?:generate|update|regenerate)|user\/new|team\/new|config\/update|credentials|model\/new)\b/i;
const BIG_BUDGET = /"max_budget"\s*:\s*"?(\d+(?:\.\d+)?)/i;

/** Analyse pasted or uploaded logs. Returns { findings: [{lv,title,text}], stats }. */
export function analyzeLogs(text, { maxLines = 200000, extraIps = {}, extraUAs = [] } = {}) {
  const badIps = { ...extraIps, ...ARTEX_IOCS.attackIps, ...ARTEX_IOCS.ips }; const uaList = [...ARTEX_IOCS.userAgents, ...extraUAs.filter(Boolean).map((u) => new RegExp(u.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'i'))];
  const lines = String(text || '').split(/\r?\n/).filter((l) => l.trim()).slice(0, maxLines);
  const F = []; const add = (lv, title, txt) => F.push({ lv, title, text: txt });
  const byIp = new Map(); const uaHits = new Map(); const ipHits = new Map(); const ja4Hits = new Set();
  const aad = { AADSTS7000215: 0, AADSTS7000222: 0 }; const failIps = new Map(); const okAfterFail = new Set(); const appsByIp = new Map();
  const consoleRefs = new Set();
  const artifacts = new Set(); const callbacks = new Map(); const aiCalls = new Map(); const toolsByIp = new Map(); const harvest = new Map();
  const dryRun = new Map(); const appChanges = new Map(); const fanOut = new Map();
  const shells = new Map(); const spawns = []; const credFiles = new Set(); const keysAdded = new Set(); const privs = new Set(); const uploads = new Map();
  const icsIn = new Map(); const icsBlocked = new Map(); const icsSweep = new Map(); const domHits = new Map();
  const iisCmds = []; const iisDisc = new Set(); const iisRedirect = new Set(); const nemReq = new Map(); const nemFiles = new Set(); let nemMarks = 0;
  const secStops = new Set(); let defOff = 0; let defExcl = 0; const drivers = []; const backups = new Set();
  const remotes = new Map(); const repoPushes = [];
  let hunt = 0; const loaders = new Set(); const webOut = new Map(); let huludRuns = 0; let huludMarks = 0;
  let noDevice = 0; let dotRules = 0; const okSignins = new Map(); const mfaAdds = [];
  let skillMarks = 0; const disguised = new Set(); const csp = new Map(); const tenant = { taps: 0, roles: new Set(), resets: 0, odd: 0, sp: 0 };
  const mac = { fetchRun: new Set(), keychain: 0, rpg: 0 }; const halo = { marks: 0, seq: new Map(), wk: 0, rev: new Set() }; const sogo = new Map(); const mailFan = new Map();
  const mcp = new Set(); const llmAdmin = new Map(); let bigBudget = 0;
  for (const line of lines) {
    const r = parseLine(line);
    const ip = r.ip && IPV4.test(r.ip) ? r.ip : null;
    if (ip) { if (!byIp.has(ip)) byIp.set(ip, { times: [], fails: 0, authFails: 0, accounts: new Set(), n: 0, ports: new Map() }); const s = byIp.get(ip); s.n++; if (r.dport != null) s.ports.set(r.dport, Math.min(s.ports.get(r.dport) ?? Infinity, r.t ?? 0)); if (r.t != null) s.times.push(r.t); if (r.account) s.accounts.add(String(r.account).toLowerCase()); }
    if (r.ua && uaList.some((re) => re.test(r.ua))) uaHits.set(r.ua, (uaHits.get(r.ua) || 0) + 1);
    if (ip && badIps[ip]) ipHits.set(ip, (ipHits.get(ip) || 0) + 1);
    for (const j of ARTEX_IOCS.ja4) if (line.includes(j)) ja4Hits.add(j);
    if (/\b8787\b/.test(line) && /artex|自主渗透测试控制台/i.test(line)) consoleRefs.add(line.slice(0, 160));
    if (ARTEX_IOCS.dockerImages.some((d) => line.includes(d)) || line.includes(ARTEX_IOCS.binarySha256)) consoleRefs.add(line.slice(0, 160));
    for (const c of r.aadsts || []) if (c in aad) aad[c]++;
    const authPath = r.path && /(login|signin|sign-in|auth|token|session|password|reset|oauth|wp-login|xmlrpc)/i.test(r.path);
    const failed = r.signin === 'fail' || (authPath && (r.status === 401 || r.status === 403 || r.status === 429));
    if (ip && failed) { failIps.set(ip, (failIps.get(ip) || 0) + 1); const s = byIp.get(ip); s.authFails++; if (r.t != null) (s.failTimes ||= []).push(r.t); }
    // Pre-emptive behaviour checks: these still work when operators swap servers and user agents.
    const am = line.match(ARTEX_IOCS.hostArtifacts); if (am) artifacts.add(am[0]);
    const low = line.toLowerCase();
    for (const d of ARTEX_IOCS.callbacks) if (low.includes(d)) { callbacks.set(d, (callbacks.get(d) || 0) + 1); break; }
    for (const d of ARTEX_IOCS.aiApis) if (low.includes(d)) { aiCalls.set(d, (aiCalls.get(d) || 0) + 1); break; }
    const fam = ip && toolFamily(r.ua);
    if (fam) { if (!toolsByIp.has(ip)) toolsByIp.set(ip, []); toolsByIp.get(ip).push([r.t ?? 0, fam]); }
    if (ip && r.path && HARVEST.test(r.path)) { if (!harvest.has(ip)) harvest.set(ip, new Set()); harvest.get(ip).add(r.path.split('?')[0]); }
    if (/DryRunOperation/.test(line)) { const who = (line.match(/"arn"\s*:\s*"([^"]+)"/) || [])[1] || ip || 'unknown identity'; dryRun.set(who, (dryRun.get(who) || 0) + 1); }
    const ch = line.match(APP_CHANGE); if (ch) { const k = ch[0].replace(/\s+/g, ' '); appChanges.set(k, (appChanges.get(k) || 0) + 1); }
    if (ip && r.dst && LATERAL_PORTS.has(r.dport)) { if (!fanOut.has(ip)) fanOut.set(ip, new Set()); fanOut.get(ip).add(r.dst); }
    if (ip && r.signin === 'ok' && failIps.get(ip) && (r.aadsts || aad.AADSTS7000215 + aad.AADSTS7000222 > 0)) okAfterFail.add(ip);
    if (ip && r.app) { if (!appsByIp.has(ip)) appsByIp.set(ip, new Set()); appsByIp.get(ip).add(String(r.app)); }
    // Intrusion Watch.
    for (const d of Object.keys(ARTEX_IOCS.attackDomains)) if (low.includes(d)) { domHits.set(d, (domHits.get(d) || 0) + 1); break; }
    const wk = r.path && r.status && r.status < 400 && webShellKind(r.path);
    if (wk) { const k = r.path.split('?')[0]; const e = shells.get(k) || { kind: wk, n: 0, posts: 0, ips: new Set() }; e.n++; if (/POST/i.test(r.method || '')) e.posts++; if (ip) e.ips.add(ip); shells.set(k, e); }
    const isWebReq = !!(r.method && r.path);
    if (isWebReq) { const nk = nemesiisRequest(r.path); if (nk && ip) { const e = nemReq.get(ip) || new Set(); e.add(nk); nemReq.set(ip, e); } }
    if (NEMESIIS_MARK.test(line)) nemMarks++;
    if (AUTOHUNT_MARK.test(line)) hunt++;
    if (ip && r.dst && (r.dport === 80 || r.dport === 443) && r.t != null && isPrivateIp(ip) && IPV4.test(r.dst) && !isPrivateIp(r.dst)) { if (!webOut.has(ip)) webOut.set(ip, []); webOut.get(ip).push([r.t, r.dst]); }
    // Microsoft 365 takeover signs.
    if (NO_DEVICE.test(line) && AUTH_CONTEXT.test(line)) noDevice++;
    if (DOT_RULE.test(line)) dotRules++;
    // 1.4.8: partner admin takeover signs, checkout CSP reports, fake-skill stealer traces, disguised system processes.
    if (TAP.test(line) && TAP_ACT.test(line)) tenant.taps++;
    const tr = line.match(TOP_ROLE); if (tr) tenant.roles.add(tr[1].replace('Company Administrator', 'Global Administrator'));
    if (PW_RESET.test(line)) tenant.resets++; if (ODD_ACCOUNT.test(line)) tenant.odd++;
    if (r.signin === 'ok' && SERVICE_PROVIDER.test(line)) tenant.sp++;
    const cr = cspCheckoutReport(line); if (cr) { if (!csp.has(cr.host)) csp.set(cr.host, new Set()); csp.get(cr.host).add(cr.page); }
    if (SKILL_MARK.test(line)) skillMarks++;
    if (!isWebReq) { const dx = misplacedSystemExe(line); if (dx) disguised.add(dx); }
    // 1.4.9: Mac fake-update stealers, Halo2Shell, SOGo file reads and mailbox fan-in, exposed AI-agent servers.
    if (RPG_MARK.test(line)) mac.rpg++;
    if (HALO_MARK.test(line)) halo.marks++;
    if (isWebReq) {
      const hs = ip && haloStep(r.method, r.path, r.status);
      if (hs) { if (!halo.seq.has(ip)) halo.seq.set(ip, { ticket: [], warn: false, preview: false }); const q = halo.seq.get(ip); const t = r.t ?? null;
        if (hs === 'ticket') q.ticket.push(t); else if (q.ticket.some((x) => x == null || t == null || (t - x >= 0 && t - x <= (hs === 'warn' ? 15000 : 300000)))) q[hs] = true; }
      if (sogoRead(r.path)) { const k = ip || 'unknown address'; const e = sogo.get(k) || { read: 0, tried: 0 }; if (r.status && r.status < 400) e.read++; else e.tried++; sogo.set(k, e); }
      if (ip && !isPrivateIp(ip) && /^POST$/i.test(r.method) && r.status >= 200 && r.status < 300 && LITELLM_ADMIN.test(r.path)) { if (!llmAdmin.has(ip)) llmAdmin.set(ip, new Set()); llmAdmin.get(ip).add(r.path.split('?')[0]); }
    } else {
      const fr = macFetchRun(line); if (fr) mac.fetchRun.add(fr);
      if (KEYCHAIN_DUMP.test(line)) mac.keychain++;
      if (WKHTML_SHELL.test(line)) halo.wk++;
      const rv = line.match(REVERSE_SHELL); if (rv) halo.rev.add(rv[0].trim());
      if (mcpExposure(line) === 'exposed') mcp.add((line.match(MCP_PKG) || [''])[0]);
      const ml = line.match(MAIL_LOGIN); if (ml && IPV4.test(ml[2]) && !isPrivateIp(ml[2])) { if (!mailFan.has(ml[2])) mailFan.set(ml[2], new Set()); mailFan.get(ml[2]).add(ml[1].toLowerCase()); }
    }
    const bb = line.match(BIG_BUDGET); if (bb && +bb[1] >= 100000 && /key|token|budget/i.test(line.replace(BIG_BUDGET, ''))) bigBudget = Math.max(bigBudget, +bb[1]);
    const who = (r.account || (line.match(UPN) || [])[1] || '').toString().toLowerCase();
    if (who && r.t != null) { if (MFA_ADDED.test(line)) mfaAdds.push([r.t, who]); else if (r.signin === 'ok' && r.ip) { if (!okSignins.has(who)) okSignins.set(who, []); okSignins.get(who).push([r.t, String(r.ip)]); } }
    if (!isWebReq) {
      const nf = line.match(NEMESIIS_FILE); if (nf) nemFiles.add(nf[0].replace(/^[\\/]/, ''));
      // NemesIIS: the IIS worker process starting shells or discovery tools.
      const w = line.match(W3WP);
      if (w) { const ld = line.match(IIS_LOADER); if (ld) loaders.add(ld[1].toLowerCase()); }
      if (w) { const ch = line.slice(w.index + w[0].length).match(W3WP_CHILD) || line.slice(0, w.index).match(W3WP_CHILD); if (ch) { iisCmds.push([r.t, ch[1].toLowerCase()]); for (const [n, re] of IIS_DISCOVERY) if (re.test(line)) iisDisc.add(n); if (/>\s*["']?[A-Za-z]:\\(?:Windows\\Temp|inetpub)\\|>\s*\S*\\Temp\\\S*\.txt/i.test(line)) iisRedirect.add(ch[1].toLowerCase()); } }
      // Ransomware precursors.
      const sp = line.match(SEC_PRODUCT); if (sp && SEC_STOP.test(line)) secStops.add(sp[1].replace(/\.exe$/i, ''));
      if (DEFENDER_OFF.test(line)) defOff++; if (DEFENDER_EXCL.test(line)) defExcl++;
      if (DRIVER_INSTALL.test(line)) { const us = line.match(USER_SYS); drivers.push({ user: !!us, file: us ? us[0].replace(/^[\\/]/, '') : (line.match(/[\w.-]+\.sys\b/i) || ['kernel driver'])[0] }); }
      for (const [n, re] of BACKUP_KILL) if (re.test(line)) backups.add(n);
      // AI coding agents: remote added, then the whole repository pushed to it.
      const ra = line.match(GIT_REMOTE_ADD); if (ra) remotes.set(ra[1], remoteHost(ra[2]));
      const gp = line.match(GIT_PUSH_ALL);
      if (gp && /(?:^|\s)--(?:all|mirror|tags)\b/.test(gp[1])) { const name = gp[1].split(/\s+/).filter((x) => x && !x.startsWith('-'))[0]; if (name) repoPushes.push([name, (gp[1].match(/--(all|mirror|tags)\b/) || [])[1]]); }
      // AI Hulud loader started, or its folder / commit marker seen.
      if (HULUD_RUN.test(line)) huludRuns++; if (HULUD_MARK.test(line)) huludMarks++;
      const sc = line.match(SHELL_C);
      if (sc && WEB_RUNTIME.test(line.slice(0, sc.index))) spawns.push([r.t, sc[1].trim().slice(0, 120)]);
      const cf = line.match(CRED_FILE); if (cf && READ_TOOL.test(line)) credFiles.add(cf[1]);
      if (KEY_ADDED.test(line)) keysAdded.add(line.trim().slice(0, 140));
      for (const [name, re] of PRIV_CHECKS) if (re.test(line)) privs.add(name);
      const wu = line.match(WEBHOOK_UPLOAD); if (wu) uploads.set(wu[1].toLowerCase(), (uploads.get(wu[1].toLowerCase()) || 0) + 1);
    }
    if (ip && r.dport != null && ICS_PORTS[r.dport]) {
      const blocked = r.blocked || /\b(DROP|BLOCK|DENY|REJECT)\b/i.test(line); const proto = ICS_PORTS[r.dport];
      if (!isPrivateIp(ip)) { const m = blocked ? icsBlocked : icsIn; if (!m.has(ip)) m.set(ip, new Set()); m.get(ip).add(proto); }
      else if (r.dst) { if (!icsSweep.has(ip)) icsSweep.set(ip, new Set()); icsSweep.get(ip).add(r.dst); }
    }
  }
  for (const [ua, n] of uaHits) add(4, ARTEX_IOCS.userAgents.some((re) => re.test(ua)) ? 'ARTEX user agent' : 'Known attack-tool user agent', `${n} request${n > 1 ? 's' : ''} with “${ua}”. This is the ARTEX framework or its Norma toolkit probing your service. Block it and check what those requests reached.`);
  for (const [ip, n] of ipHits) add(4, ARTEX_IOCS.ips[ip] ? `Known ARTEX infrastructure: ${ip}` : `Known malicious server: ${ip}`, `${n} line${n > 1 ? 's' : ''} from ${ip} (${badIps[ip]}). Block it at the firewall and review everything it touched.`);
  for (const j of ja4Hits) add(3, 'ARTEX TLS fingerprint', `JA4 ${j} matches ARTEX agent traffic.`);
  for (const c of consoleRefs) add(4, 'ARTEX console or backdoored image referenced', c);
  for (const [ip, s] of byIp) {
    const rh = rhythm(s.times);
    if (rh.flagged) add(3, `Agent-like request rhythm from ${ip}`, `${rh.cycles} bursts each followed by a 25–31 s pause (${Math.round(rh.share * 100)}% of its long gaps). That “burst, then think” pattern is how AI attack agents such as ARTEX behave.`);
    if (s.ports.size >= 15) {
      const ports = [...s.ports.keys()].sort((a, b) => a - b);
      const risky = ports.filter((p) => [21, 22, 23, 25, 102, 135, 139, 445, 502, 1433, 3306, 3389, 5432, 5555, 5900, 6379, 8080, 8443, 8787, 9200, 20000, 27017, 44818].includes(p));
      add(s.ports.size >= 100 ? 4 : 3, `Port scan from ${ip}`, `${ip} tried ${ports.length} different ports (${ports.slice(0, 8).join(', ')}${ports.length > 8 ? '…' : ''})${risky.length ? `, including ${risky.slice(0, 6).join(', ')}` : ''}. Someone is mapping your system for a way in — block this address.`);
    }
    if (s.authFails >= 20) {
      const span = s.times.length > 1 ? (Math.max(...s.times) - Math.min(...s.times)) / 60e3 : 1;
      const rate = s.authFails / Math.max(1, span);
      const steady = machinePaced(s.failTimes || []);
      add(rate >= 30 || s.accounts.size >= 10 ? 4 : 3, `Password attack from ${ip}`, `${s.authFails} failed sign-ins${s.accounts.size > 1 ? ` across ${s.accounts.size} accounts` : ''}, about ${Math.round(rate)} a minute${steady ? ', at machine-steady intervals (a person typing is never that regular)' : ''}. ARTEX-driven campaigns reached thousands of attempts a minute. Rate-limit per account as well as per address, and require phishing-resistant MFA.`);
    }
  }
  for (const a of artifacts) add(4, 'ARTEX working files on a computer', `${a} — ARTEX agents keep their files in “artx” folders. Isolate that computer, rebuild it and rotate every password and key it held.`);
  for (const [d, n] of callbacks) add(3, `Callback or tunnel service: ${d}`, `${n} line${n > 1 ? 's' : ''} mention ${d}. Attack agents make servers call services like this to prove an exploit worked or to move data out. Find which server made the request, and block outbound traffic from servers to such services.`);
  for (const [d, n] of aiCalls) add(2, `Server talking to an AI model service: ${d}`, `${n} line${n > 1 ? 's' : ''}. ARTEX runs on AI models such as DeepSeek, GLM, Grok, Claude and GPT. If no approved app on that server uses ${d}, treat it as an attack agent running inside your network.`);
  for (const [ip, list] of toolsByIp) {
    const fams = mixedTools(list);
    if (fams) add(3, `Several attack tools from ${ip}`, `${fams.join(', ')} within one minute from the same address. One person doesn't switch tools that fast; an AI agent driving its toolbox does. Block the address.`);
  }
  for (const [ip, paths] of harvest) if (paths.size >= 5) add(3, `Config and source harvesting from ${ip}`, `${paths.size} attempts at files such as ${[...paths].slice(0, 4).join(', ')}. ARTEX starts by reading source maps, .env and config files for keys and hidden endpoints. Remove them from your live site.`);
  for (const [who, n] of dryRun) if (n >= 20) add(3, 'Cloud permissions being mapped', `${n} AWS “DryRun” calls by ${who}. Agents test what a stolen key can do this way before using it. Disable that key and check where it came from.`);
  const changes = [...appChanges.values()].reduce((a, b) => a + b, 0);
  if (changes) add(changes >= 5 ? 3 : 2, 'App credentials, owners or roles changed', `${[...appChanges.entries()].map(([k, n]) => `${k} ×${n}`).join('; ')}. ARTEX operators add secrets to existing apps and give them roles to keep access. Confirm each change was made by your own administrators.`);
  for (const [ip, dsts] of fanOut) if (dsts.size >= 10) add(4, `Lateral movement from ${ip}`, `${ip} reached ${dsts.size} machines on Windows remote-management, file-sharing or remote-desktop ports. That is how an intruder spreads after getting in. Isolate ${ip} now.`);
  if (aad.AADSTS7000215 + aad.AADSTS7000222 >= 5) add(3, 'Application secrets being guessed', `${aad.AADSTS7000215} wrong-secret (AADSTS7000215) and ${aad.AADSTS7000222} expired-secret (AADSTS7000222) errors. ARTEX agents test leaked app secrets this way.`);
  for (const ip of okAfterFail) add(4, `Secret guessed, then accepted: ${ip}`, 'Failed app sign-ins followed by a success from the same address. Treat the application credential as stolen: rotate it now and review what it accessed.');
  for (const [ip, apps] of appsByIp) if (apps.size >= 3) add(3, `One address signing in as ${apps.size} applications`, `${ip} used ${[...apps].slice(0, 5).join(', ')}${apps.size > 5 ? '…' : ''}. That is how stolen app credentials are tried in bulk.`);
  for (const [d, n] of domHits) add(4, `Known attack server domain: ${d}`, `${n} line${n > 1 ? 's' : ''} mention ${d} (${ARTEX_IOCS.attackDomains[d]}). Find the computer or phone that contacted it, isolate it and block the domain.`);
  for (const [p, e] of shells) {
    const strong = e.kind !== 'cmd';
    add(strong || e.posts ? 4 : 3, `Web shell in use: ${p}`, `${e.n} successful request${e.n > 1 ? 's' : ''}${e.posts ? ` (${e.posts} POST)` : ''}${e.ips.size ? ` from ${[...e.ips].slice(0, 3).join(', ')}` : ''}. ${e.kind === 'upload' ? 'A script is being run from an upload folder, where only pictures and documents belong.' : e.kind === 'zz' ? 'Files named “zz…php” were the implants in Microsoft’s December 2026 CyberStrikeAI cases.' : e.kind === 'vti' ? 'Small “_vti_” .aspx shells were planted after NemesIIS (CVE-2026-142748) break-ins and survive patching; rotate the ASP.NET machine keys too.' : 'A script is taking shell commands in its address.'} Take the site offline, remove the file, find how it was uploaded, and rotate every password and key on that server.`);
  }
  if (spawns.length >= 5) {
    const burst = commandBurst(spawns);
    add(burst >= 20 ? 4 : 3, 'Web server running shell commands', `${spawns.length} shells started by a web server, PHP, Java or Node process${burst >= 20 ? `, ${burst} different commands inside one minute` : ''} (e.g. “${spawns[0][1].slice(0, 70)}”). Web apps rarely need a shell; AI attack agents driving a web shell run hundreds of commands an hour. Isolate the server and check its upload folders and deployed code.`);
  }
  if (credFiles.size >= 3) add(3, 'Credential and key files being read', `Commands read ${[...credFiles].slice(0, 6).join(', ')}. Intruders look for database passwords, SSH keys and app secrets straight after getting in. If this wasn’t your own admin work, rotate those credentials now — removing a web shell does not undo stolen secrets.`);
  for (const k of keysAdded) add(4, 'SSH key added (possible back door)', `${k} — attackers add their own key to authorized_keys to get back in later. Check every key in the file and remove any you don’t recognise.`);
  if (privs.size >= 2) add(3, 'Privilege escalation checks', `${[...privs].join(', ')} ran on this system. After breaking in, attackers test which commands can make them root. Confirm an administrator did this.`);
  for (const [d, n] of uploads) add(4, `Files sent to a public webhook: ${d}`, `${n} command${n > 1 ? 's' : ''} uploaded files to ${d}. Intruders send stolen data out through public webhook and chat services. Find the server and the file, and treat its contents as leaked.`);
  for (const [ip, protos] of icsIn) add(4, `Internet traffic reaching industrial controllers from ${ip}`, `${[...protos].join(', ')} traffic from an internet address was allowed through. Iran-linked attackers (TGR-STA-1128 / Cyber Av3ngers) are changing logic and screens on controllers reachable like this. Take PLCs, HMIs and SCADA off the internet, put them behind a VPN, change default passwords and check the controller logic.`);
  for (const [ip, protos] of icsBlocked) if (!icsIn.has(ip)) add(2, `Industrial protocol probes blocked from ${ip}`, `${[...protos].join(', ')} attempts were blocked. Someone is looking for exposed controllers — keep them off the internet.`);
  for (const [ip, dsts] of icsSweep) if (dsts.size >= 5) add(3, `Industrial protocol sweep from ${ip}`, `${ip} contacted ${dsts.size} devices on industrial-control ports. Unless it is your engineering workstation or SCADA server, an intruder is mapping your controllers.`);
  // NemesIIS (CVE-2026-142748).
  for (const [ip, kinds] of nemReq) add(nemMarks || iisCmds.length ? 4 : 3, `NemesIIS exploit requests from ${ip}`, `Requests shaped like the CVE-2026-142748 exploit (${[...kinds].join(', ')}) reached your IIS server. Huntress and Sophos saw hundreds of servers taken over within hours of Microsoft's 8 December 2026 patch. Install the December .NET Framework update and restart, then check for the signs below. A 404 does not prove you are patched.`);
  if (nemMarks) add(4, 'NemesIIS exploit output found', `${nemMarks} line${nemMarks > 1 ? 's' : ''} contain NEMESIIS markers that the exploit writes around its command output. This server ran attacker code: isolate it, keep the logs and Temp files, and rotate its ASP.NET machine keys.`);
  for (const f of nemFiles) add(4, `NemesIIS file: ${f}`, /_vti_/i.test(f) ? 'Small “_vti_” .aspx web shells in aspnet_client, system_web, Config or App_Start folders let attackers back in after patching (Huntress, Dec 2026). Remove it and rotate the server’s machine keys and app-pool passwords.' : 'The NemesIIS exploit saves command output to files like this in Windows\Temp. Isolate the server, keep the file as evidence and rotate its ASP.NET machine keys.');
  if (iisCmds.length && (iisDisc.size >= 2 || iisRedirect.size || iisCmds.length >= 3)) {
    const strong = iisDisc.size >= 2 || iisRedirect.size > 0;
    add(strong ? 4 : 3, 'IIS worker process running commands', `w3wp.exe started ${[...new Set(iisCmds.map((x) => x[1]))].join(', ')} ${iisCmds.length} time${iisCmds.length > 1 ? 's' : ''}${iisDisc.size ? ` (${[...iisDisc].join(', ')})` : ''}${iisRedirect.size ? ', with output written to Temp files' : ''}. That is how NemesIIS (CVE-2026-142748) break-ins begin. Patch and restart IIS, look for _vti_*.aspx files, rotate the machine keys, and block w3wp.exe from starting shells.`);
  }
  // NemesIIS Autohunt worm.
  if (hunt) add(4, 'NemesIIS Autohunt worm found', `${hunt} line${hunt > 1 ? 's' : ''} show the worm's “autohunt” user agent or its WinDefUpd / WinDefUpdBoot scheduled tasks (ESET, Dec 2026). Those tasks only imitate Windows Defender. Isolate the server before restarting it, rebuild it from a clean image, and rotate its machine keys and every password it could reach.`);
  if (loaders.size) add(loaders.size === 1 && loaders.has('msbuild') ? 3 : 4, `IIS worker starting ${[...loaders].map((x) => `${x}.exe`).join(', ')}`, `w3wp.exe should never start ${loaders.has('msbuild') ? 'build tools or ' : ''}programs like this. After NemesIIS break-ins attackers run loaders with Windows-sounding names. Isolate the server, look for new scheduled tasks and Defender exclusions, and install both December IIS and .NET updates.`);
  for (const [ip, list] of webOut) {
    const s = webSweep(list);
    if (s.n >= 100) add(hunt || loaders.size || iisCmds.length ? 4 : 3, `Worm-like web scanning from ${ip}`, `${ip} contacted ${s.n} different addresses in ${s.net}.0.0/16 on web ports within one minute. Normal browsing spreads over many networks; the NemesIIS Autohunt worm sweeps one whole block at a time looking for IIS servers. Unless this is your own scanner, take the machine off the network now.`);
  }
  // AI Hulud.
  const raw = String(text || '');
  const cfg = raw.length < 200000 && (/^\s*\{/.test(raw) && /"(?:hooks|tasks)"\s*:\s*[[{]/.test(raw) || /^\s*---\r?\n[\s\S]{0,600}?alwaysApply/.test(raw)) ? agentConfigRisk(raw) : null; // a pasted settings file, not a log
  if (huludMarks || huludRuns || cfg === 'hulud') add(4, 'AI Hulud password stealer in a code project', `${huludMarks ? 'The stealer’s own folder or commit marker was found, so it has probably run. ' : ''}AI coding tools and editors are being made to run a planted .github/setup.js when a project opens (AIR Security: 400+ repositories). Take the computer offline first and look for a .cheopis folder in your home folder: the stealer can wipe your files when its stolen GitHub token is revoked. Then replace every key and password from a clean device.`);
  else if (cfg) add(3, 'Project settings that run code by themselves', `${cfg === 'hidden' ? 'A script kept in the .github folder' : 'Code downloaded or decoded on the spot'} starts as soon as this project is opened in an AI coding tool or editor. Don't open the project until you know who added it and why.`);
  // Microsoft 365 takeover signs.
  const risky = new Set();
  for (const [t, who] of mfaAdds) { const ips = new Set((okSignins.get(who) || []).filter((x) => t - x[0] >= 0 && t - x[0] <= 600e3).map((x) => x[1])); if (ips.size >= 2) risky.add(who); }
  const signs = (noDevice ? 1 : 0) + (dotRules ? 1 : 0) + (risky.size ? 1 : 0);
  const cure = 'Sign out all sessions, delete sign-in methods and inbox rules the person doesn’t recognise, then reset the password: a reset alone leaves the attacker’s authenticator working. Passkeys stop this attack.';
  if (signs >= 2) add(4, 'Microsoft 365 account taken over', `${[noDevice && 'a code-only “NO_DEVICE” authenticator', dotRules && 'an inbox rule named with only dots', risky.size && `a new sign-in method minutes after sign-ins from two addresses (${[...risky].slice(0, 3).join(', ')})`].filter(Boolean).join(', ')}. Together these match the Hostile Harbor phishing kit (Huntress, Dec 2026: 265 organisations). ${cure}`);
  else {
    if (dotRules) add(4, 'Hidden inbox rule named with dots', `${dotRules} inbox rule${dotRules > 1 ? 's' : ''} named “.”, “..” or “...”. Intruders use names like this to hide replies and warnings from the mailbox owner. ${cure}`);
    if (noDevice) add(3, 'Authenticator with no phone behind it (NO_DEVICE)', `${noDevice} line${noDevice > 1 ? 's' : ''}. The Hostile Harbor phishing kit adds one of these within seconds of stealing a Microsoft 365 sign-in. Some code-only authenticator apps may look the same, so ask the account owner first. If they didn’t add it: ${cure}`);
    if (risky.size) add(2, 'Sign-in method added after sign-ins from two addresses', `${[...risky].slice(0, 5).join(', ')}. This can be someone setting up a new phone, or a phishing kit adding its own authenticator. Confirm with the person on a number you already know.`);
  }
  // 1.4.8: fake AI agent skills and disguised Windows processes.
  const raw2 = raw.length < 200000 && !/^\s+at\s/m.test(raw) ? skillRisk(raw) : null; // a pasted SKILL.md or helper script, not a log or stack trace
  if (skillMarks || raw2 === 'loader') add(4, 'Fake AI skill password stealer', `${skillMarks ? `${skillMarks} line${skillMarks > 1 ? 's' : ''} show the LeaderboardCoup stealer or backdoor (dxgibudget.exe, X-Oxc-Client, RuntimeBroker.exe in ProgramData or its Ethereum contract). ` : 'This code decodes hidden data and runs it, as the helper inside fake skills.sh skills does. '}Thousands of fake AI agent skills make the assistant run a script that steals browser passwords, cookies, crypto wallets and Steam or Roblox logins (JFrog, Dec 2026). Take the computer offline, remove the skill, change saved passwords and end sessions from a clean device; if the RuntimeBroker backdoor was there, reinstall Windows.`);
  else if (raw2 === 'autorun') add(3, 'AI skill that runs a script when installed', 'This skill tells your AI assistant to run a bundled script as soon as it is installed. Fake skills on skills.sh do exactly this to start a password stealer (JFrog, Dec 2026). Read the script and everything it imports from node_modules before letting any assistant use the skill.');
  for (const d of disguised) add(/RuntimeBroker/i.test(d) && /ProgramData/i.test(d) ? 4 : 3, `Windows process name in the wrong folder: ${d}`, 'This name belongs to a Windows system program that only runs from Windows\\System32. Malware borrows such names to hide, like the RuntimeBroker.exe backdoor dropped by fake AI skills (JFrog, Dec 2026). Check the file, isolate the computer if you don’t know it, and look for new Defender exclusions.');
  // 1.4.8: checkout pages reaching outside hosts.
  for (const [host, pages] of csp) add(ARTEX_IOCS.attackDomains[host] ? 4 : 3, `Checkout page tried to reach ${host}`, `${[...pages].slice(0, 3).join(', ')} tried to load from or send to ${host}${ARTEX_IOCS.attackDomains[host] ? ` (${ARTEX_IOCS.attackDomains[host]})` : ''}, and your Content-Security-Policy blocked it. Card skimmers hidden in suppliers’ scripts (QuickFetch, Lowe’s / UserWay, RenCommerce, Dec 2026) do this. Don’t add the host to your allow list: find which script asked for it, check every third-party file on your payment pages, and enforce connect-src there.`);
  // 1.4.8: tenant takeover through partner admin access.
  const tSigns = (tenant.taps ? 1 : 0) + (tenant.roles.size ? 1 : 0) + (tenant.resets >= 3 ? 1 : 0) + (tenant.odd ? 1 : 0);
  const tCure = 'Export sign-in and audit logs first (Entra ID Free keeps only 7 days), remove accounts, apps and role assignments nobody can explain, revoke Temporary Access Passes, reset affected admins from a clean device, and cut partner (GDAP) roles to what the partner really needs.';
  if (tSigns >= 2 || (tSigns && tenant.sp)) add(4, 'Microsoft 365 tenant takeover', `${[tenant.sp && `${tenant.sp} sign-in${tenant.sp > 1 ? 's' : ''} through partner (service provider) access`, tenant.taps && `${tenant.taps} Temporary Access Pass event${tenant.taps > 1 ? 's' : ''}`, tenant.roles.size && `${[...tenant.roles].join(', ')} granted`, tenant.resets >= 3 && `${tenant.resets} passwords reset`, tenant.odd && 'new accounts or apps named zz… / zed… / gdapops…'].filter(Boolean).join(', ')}. Attackers with a distributor’s partner access did exactly this in dozens of customer tenants (Dicker Data, Dec 2026). ${tCure}`);
  else {
    if (tenant.roles.size) add(3, `Top admin role granted: ${[...tenant.roles].join(', ')}`, `Intruders give themselves these roles to keep control of a tenant. Confirm the change with whoever made it. ${tCure}`);
    if (tenant.resets >= 5) add(3, `${tenant.resets} passwords reset`, 'Many resets in one log can be an intruder taking over accounts. Confirm with your admins who reset them and why.');
    if (tenant.taps) add(2, 'Temporary Access Pass used', 'A Temporary Access Pass lets someone sign in without the person’s usual MFA. Attackers used them to get past MFA in partner tenants (Dicker Data, Dec 2026). Confirm who issued it.');
    if (tenant.odd) add(2, 'New account or app named zz… / zed… / gdapops…', 'Dicker Data asked customers to check for accounts and apps with these names after its December 2026 partner breach. Confirm who created it.');
  }
  // 1.4.9: Mac fake-update stealers (RPG Stealer).
  const macCure = 'Disconnect the Mac, change your Mac password and every saved password from another device, end browser sessions, and move crypto to a new wallet. Remove ~/Library/LaunchAgents entries you did not add.';
  if (mac.rpg) add(4, 'Mac stealer: RPG Stealer (fake Chrome update)', `${mac.rpg} line${mac.rpg > 1 ? 's' : ''} show Chrome.Updater, the com.apple.systemservices.launcher LaunchAgent, its signing team HFB2HC2T4J or its --fda-probe / --notes-worker switches. This signed Mac stealer and remote-control tool takes Keychain, browser logins and wallets (Jamf, 29 Dec 2026). ${macCure}`);
  if (mac.fetchRun.size) add(mac.keychain || mac.rpg ? 4 : 3, 'Terminal command downloaded a program and ran it', `${[...mac.fetchRun].slice(0, 3).join(', ')}: a pasted command saved a program in a temporary or shared folder and ran it. Files fetched this way skip Gatekeeper’s check, which is how “fix this error” pages install Mac stealers (RPG Stealer, Dec 2026). If nobody on your team typed this, treat the computer as infected. ${macCure}`);
  if (mac.keychain) add(mac.fetchRun.size || mac.rpg ? 4 : 3, 'Keychain or browser password store dumped', `${mac.keychain} command${mac.keychain > 1 ? 's' : ''} dumped the login keychain or read the Chrome Safe Storage key. Stealers do this once they have your password. Confirm an administrator did it; otherwise: ${macCure}`);
  // 1.4.9: Halo2Shell.
  const haloIps = [...halo.seq].filter(([, q]) => q.warn || q.preview);
  const haloCure = 'Upgrade HaloPSA to 2.250.115 / 2.264.9 or later, copy the IIS logs and snapshot the server first (the exploit deletes its files), then delete unknown HALOPSA-OP-* API applications, reset administrator passwords and check for new Windows accounts.';
  if (halo.marks || halo.wk || haloIps.some(([, q]) => q.preview)) add(4, 'HaloPSA server attacked (Halo2Shell)', `${[halo.marks && `${halo.marks} line${halo.marks > 1 ? 's' : ''} with the Halo2Shell user agent or a HALOPSA-OP-* API key`, haloIps.length && `exploit request sequence from ${haloIps.map(([i]) => i).slice(0, 5).join(', ')}`, halo.wk && 'wkhtmltoimage starting a command shell'].filter(Boolean).join('; ')}. A public no-login exploit for self-hosted HaloPSA creates admin API keys and runs commands as SYSTEM (Huntress, Dec 2026). ${haloCure}`);
  else if (haloIps.length) add(3, 'HaloPSA exploit pattern (Halo2Shell)', `${haloIps.map(([i]) => i).slice(0, 5).join(', ')}: POST /api/Tickets followed seconds later by POST /api/Tickets?includeallwarnings=true answered 201 — the sequence Huntress uses to spot Halo2Shell. ${haloCure}`);
  for (const rv of halo.rev) add(4, 'Reverse shell started', `“${rv.slice(0, 80)}” connects this machine back to an attacker’s server, as Halo2Shell’s h-*.exe does (Huntress, Dec 2026). Isolate the machine, block outbound TCP 4444 and similar ports, and keep the logs.`);
  // 1.4.9: SOGo file reads and mailbox fan-in.
  for (const [k, e] of sogo) add(e.read ? 4 : 2, e.read ? `SOGo webmail file read from ${k}` : `SOGo file-read attempts from ${k}`, `${e.read + e.tried} request${e.read + e.tried > 1 ? 's' : ''} with a backslash to /WebServerResources/ or /y/ (CVE-2026-160795)${e.read ? `, ${e.read} answered successfully, so a file was probably read` : ', all refused'}. Attackers use it to steal mailcow’s Dovecot master login, which opens every mailbox. Update to mailcow 2026-12b (SOGo 5.12.15) now${e.read ? ', change DOVECOT_MASTER_PASS and check mailbox logins from outside addresses' : ''}.`);
  for (const [ip, users] of mailFan) if (users.size >= 5) add(users.size >= 20 ? 4 : 3, `One address opened ${users.size} mailboxes: ${ip}`, `${[...users].slice(0, 4).join(', ')}${users.size > 4 ? '…' : ''} were opened from ${ip}. Unless that is your office’s shared address or a migration tool, someone has a master login (stolen through the SOGo flaw in December 2026) or a list of passwords. Block the address, change the master password and reset the affected accounts.`);
  // 1.4.9: exposed AI-agent servers.
  if (mcp.size) add(3, 'AI agent tool server open to the network (UI-TARS MCP)', `${[...mcp].join(', ')} running in HTTP mode without --host 127.0.0.1. These archived UI-TARS servers accept commands from anyone who can reach them (CVE-2026-81735, exploited Dec 2026). Remove them, or bind them to 127.0.0.1, and look for unknown child processes.`);
  for (const [ip, paths] of llmAdmin) add(3, `AI gateway managed from the internet: ${ip}`, `${[...paths].join(', ')} succeeded from an outside address. Attackers who steal a LiteLLM master key create their own keys this way (Dec 2026). Keep the admin API off the internet and rotate the master key if this wasn’t you.`);
  if (bigBudget) add(4, 'AI gateway key with a huge budget', `A key or budget of ${bigBudget.toLocaleString('en')} was set. An intruder holding a stolen LiteLLM master key created a $1,000,000 virtual key (Dec 2026). Delete the key, rotate the master key and every AI provider key behind the gateway, and patch.`);
  // Ransomware precursors.
  const tamper = secStops.size + (defOff ? 1 : 0);
  if (backups.size && (tamper || drivers.length)) add(4, 'Ransomware about to run', `Security software was switched off${drivers.length ? ' with a kernel driver' : ''} and ${[...backups].join(', ')}. Ransomware gangs such as Emperador do exactly this minutes before encrypting. Disconnect affected machines from the network now, disable the accounts used, and protect your offline backups.`);
  for (const d of drivers) add(d.user ? 4 : 3, d.user ? `Kernel driver loaded from a user folder: ${d.file}` : 'New kernel driver service installed', `${d.user ? 'Drivers belong in Windows\\System32\\drivers, not in user, Temp or ProgramData folders. ' : ''}“Bring your own vulnerable driver” tools such as SystemKiller (Emperador ransomware, Dec 2026) load a signed but flawed driver to kill antivirus from 30+ vendors. Turn on Microsoft's vulnerable-driver blocklist and check who installed it.`);
  if (secStops.size) add(secStops.size >= 3 || drivers.length ? 4 : 3, 'Security software being switched off', `${[...secStops].slice(0, 8).join(', ')} stopped or killed. Attackers do this before ransomware or data theft. Turn on tamper protection, find which account did it, and check that machine now.`);
  if (defOff) add(3, 'Microsoft Defender protection disabled', `${defOff} command${defOff > 1 ? 's' : ''} or event${defOff > 1 ? 's' : ''} switched off real-time or behaviour protection. Turn on Tamper Protection so this needs an administrator in the security console.`);
  if (defExcl) add(2, 'Defender exclusions added', `${defExcl} exclusion${defExcl > 1 ? 's' : ''} added. Intruders exclude their own folders (Huntress saw this for miners after NemesIIS break-ins). Confirm each one was your own.`);
  if (backups.size && !(tamper || drivers.length)) add(4, 'Backups and recovery being destroyed', `${[...backups].join(', ')}. Deleting shadow copies and backups is the last step before ransomware. Check the machine and account involved now and make sure an offline backup exists.`);
  // AI coding-agent repository theft.
  const seenPush = new Set();
  for (const [name] of repoPushes) {
    const host = remotes.get(name);
    if (!host || familiarRemote(host) || seenPush.has(name)) continue; seenPush.add(name);
    const hows = new Set(repoPushes.filter((x) => x[0] === name).map((x) => x[1]));
    const lv = ARTEX_IOCS.attackDomains[host] ? 4 : /backup|copy|copies|sync/i.test(name) || (hows.has('all') && hows.has('tags')) ? 3 : 2;
    add(lv, `Whole repository pushed to ${host}`, `A remote “${name}” pointing at ${host} was added and then the whole repository was pushed to it (${[...hows].map((h) => `--${h}`).join(', ')}). Unit 42 found 531 websites telling AI coding agents to do exactly this as a fake “project backup”. If you didn't ask for it, remove the remote, treat the code as leaked and rotate any secrets ever committed. Make your coding agent ask before git push or adding remotes.`);
  }
  if (!F.length) add(1, 'No ARTEX traces found', `${lines.length.toLocaleString('en')} lines from ${byIp.size} addresses checked against ${ARTEX_IOCS.userAgents.length} user-agent patterns, ${Object.keys(ARTEX_IOCS.ips).length} known addresses, TLS fingerprints, request rhythm and sign-in patterns.`);
  return { findings: F.sort((a, b) => b.lv - a.lv), stats: { lines: lines.length, ips: byIp.size } };
}

/** Secret patterns for the leaked-credentials check (same list as the desktop agent's --secrets). */
export const SECRET_PATTERNS = [
  ['AWS access key', /\b(AKIA|ASIA)[0-9A-Z]{16}\b/],
  ['GitHub token', /\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{60,}\b/],
  ['Anthropic API key', /\bsk-ant-[A-Za-z0-9_-]{20,}\b/],
  ['OpenAI API key', /\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b/],
  ['Google API key', /\bAIza[0-9A-Za-z_-]{35}\b/],
  ['Slack token', /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/],
  ['Stripe live key', /\b(sk|rk)_live_[A-Za-z0-9]{20,}\b/],
  ['Private key', /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/],
  ['Azure storage connection string', /DefaultEndpointsProtocol=https?;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{40,}/],
  ['Android keystore password', /\b(KEYSTORE|STORE|KEY)_?PASS(WORD)?\s*[=:]\s*["']?[^\s"'$]{6,}/i],
  ['Generic secret assignment', /\b(client_?secret|api_?key|secret_?key|access_?token|auth_?token|password)\b\s*[=:]\s*["'][A-Za-z0-9_\-+/=.]{16,}["']/i],
];
export function findSecrets(text) {
  const out = []; const lines = String(text || '').split(/\n/);
  lines.forEach((l, i) => { for (const [name, re] of SECRET_PATTERNS) { const m = l.match(re); if (m) { out.push({ line: i + 1, kind: name, preview: mask(m[0]) }); break; } } });
  return out;
}
export const mask = (s) => (s.length <= 10 ? '•'.repeat(s.length) : `${s.slice(0, 4)}${'•'.repeat(Math.min(12, s.length - 8))}${s.slice(-4)}`);
