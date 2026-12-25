import dns from 'node:dns/promises';
import net from 'node:net';

export const USER_AGENT = 'isipok-cli/1.0.0 (+https://github.com/RogueAI2077/isipok)';

const DATACENTER_KEYWORDS = [
  'amazon', 'aws', 'google cloud', 'google llc', 'microsoft', 'azure',
  'digitalocean', 'linode', 'akamai connected cloud', 'vultr', 'choopa',
  'ovh', 'hetzner', 'oracle', 'alibaba', 'aliyun', 'tencent', 'huawei cloud',
  'cloudflare', 'fastly', 'datacamp', 'm247', 'leaseweb', 'contabo', 'kamatera',
  'racknerd', 'colocrossing', 'psychz', 'dmit', 'bandwagon', 'it7', 'hosting',
  'datacenter', 'data center', 'server', 'cloud', 'vps', 'colocation', 'dedi',
  'cdn', 'zenlayer', 'akari', 'nearoute', 'sharktech', 'buyvm', 'frantech'
];

const RESIDENTIAL_PTR_HINTS = [
  /\.res\./i, /\.home\./i, /\.dhcp\./i, /\.dynamic\./i, /\.dsl\./i,
  /\.cable\./i, /\.fiber\./i, /\.ftth\./i, /\.broadband\./i, /\.adsl\./i,
  /\.pool\./i, /\.cust\./i, /\.consumer\./i, /comcast\.net$/i,
  /verizon\.net$/i, /att\.net$/i, /spectrum\.com$/i, /btcentralplus\.com$/i,
  /virginm\.net$/i, /ocn\.ne\.jp$/i, /bbtec\.net$/i, /hinet\.net$/i
];

const HOSTING_PTR_HINTS = [
  /amazonaws\.com$/i, /googleusercontent\.com$/i, /linodeusercontent\.com$/i,
  /vultrusercontent\.com$/i, /digitalocean\.com$/i, /ovh\.(net|ca)$/i,
  /your-server\.de$/i, /contaboserver\.net$/i, /datacamp/i, /cdn77/i,
  /m247\.com$/i, /leaseweb/i, /cloud\./i, /vps\./i, /srv\./i, /host\./i
];

export const AI_ENDPOINTS = [
  { id: 'claude-web', name: 'Claude Web', url: 'https://claude.ai/robots.txt' },
  { id: 'anthropic-api', name: 'Anthropic API', url: 'https://api.anthropic.com/' },
  { id: 'chatgpt-web', name: 'ChatGPT Web', url: 'https://chatgpt.com/robots.txt' },
  { id: 'openai-api', name: 'OpenAI API', url: 'https://api.openai.com/' },
  { id: 'gemini-api', name: 'Gemini API', url: 'https://generativelanguage.googleapis.com/' }
];

export function isValidIp(value) {
  if (typeof value !== 'string') return false;
  const s = value.trim();
  if (!s || s.length > 45) return false;
  return net.isIP(s) !== 0;
}

export function maskIp(ip) {
  if (typeof ip !== 'string' || !ip.trim()) return '';
  const s = ip.trim();
  const ver = net.isIP(s);
  if (ver === 4) {
    const [a, b] = s.split('.');
    return `${a}.${b}.*.*`;
  }
  if (ver === 6) {
    const parts = s.split(':').filter((p, i) => i < 2 || p !== '');
    return `${parts.slice(0, 2).join(':')}:*:*:*`;
  }
  return s;
}

export function maskHostname(hostname) {
  if (typeof hostname !== 'string' || !hostname.trim()) return '';
  const parts = hostname.trim().split('.');
  if (parts.length <= 2) return '***';
  return `[masked].${parts.slice(-2).join('.')}`;
}

export function maskReport(report) {
  if (!report || typeof report !== 'object') return report;
  const maskedIp = maskIp(report.ip);
  const maskedPtrList = Array.isArray(report.ptr?.hostnames)
    ? report.ptr.hostnames.map(maskHostname)
    : [];
  const maskedSignals = Array.isArray(report.assessment?.signals)
    ? report.assessment.signals.map((sig) => {
        if (sig.code === 'hosting_ptr') {
          return { ...sig, message: `Reverse DNS points to a hosting domain (${maskedPtrList[0] || '[masked]'})` };
        }
        return sig;
      })
    : [];

  return {
    ...report,
    ip: maskedIp,
    geo: report.geo ? { ...report.geo, ip: maskedIp } : report.geo,
    rdap: report.rdap
      ? {
          ...report.rdap,
          startAddress: report.rdap.startAddress ? maskIp(report.rdap.startAddress) : '',
          endAddress: report.rdap.endAddress ? maskIp(report.rdap.endAddress) : ''
        }
      : null,
    ptr: report.ptr ? { ...report.ptr, hostnames: maskedPtrList } : report.ptr,
    assessment: report.assessment ? { ...report.assessment, signals: maskedSignals } : report.assessment
  };
}

export function parseCloudflareTrace(text) {
  const out = {};
  for (const line of String(text || '').split(/\r?\n/)) {
    const idx = line.indexOf('=');
    if (idx > 0) {
      out[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
    }
  }
  return out;
}

export function detectOrgClass(orgText = '', asnText = '') {
  const haystack = `${orgText} ${asnText}`.toLowerCase();
  const matched = DATACENTER_KEYWORDS.filter((kw) => haystack.includes(kw));
  if (matched.length > 0) {
    return { classification: 'hosting_or_cloud', matchedKeywords: matched };
  }
  if (!haystack.trim()) {
    return { classification: 'unknown', matchedKeywords: [] };
  }
  return { classification: 'isp_or_non_cloud', matchedKeywords: [] };
}

export function classifyPtr(hostnames = []) {
  const list = Array.isArray(hostnames) ? hostnames.filter((x) => typeof x === 'string' && x.trim()) : [];
  if (list.length === 0) return { label: 'none', hostnames: [] };
  const first = list[0];
  if (HOSTING_PTR_HINTS.some((re) => re.test(first))) {
    return { label: 'hosting_ptr', hostnames: list };
  }
  if (RESIDENTIAL_PTR_HINTS.some((re) => re.test(first))) {
    return { label: 'residential_ptr', hostnames: list };
  }
  return { label: 'generic_ptr', hostnames: list };
}

export function getTimezoneOffsetMinutes(timeZone, at = new Date()) {
  if (typeof timeZone !== 'string' || !timeZone.trim()) return null;
  try {
    const fmt = new Intl.DateTimeFormat('en-US', {
      timeZone,
      timeZoneName: 'shortOffset',
      hour: '2-digit',
      minute: '2-digit'
    });
    const part = fmt.formatToParts(at).find((p) => p.type === 'timeZoneName')?.value || '';
    if (part === 'GMT' || part === 'UTC') return 0;
    const m = part.match(/(?:GMT|UTC)([+-])(\d{1,2})(?::?(\d{2}))?/);
    if (!m) return null;
    const sign = m[1] === '-' ? -1 : 1;
    const hours = Number(m[2]);
    const mins = Number(m[3] || '0');
    return sign * (hours * 60 + mins);
  } catch {
    return null;
  }
}

export function compareTimezones(localTz, ipTz, at = new Date()) {
  const localOffset = getTimezoneOffsetMinutes(localTz, at);
  const ipOffset = getTimezoneOffsetMinutes(ipTz, at);
  if (localOffset === null || ipOffset === null) {
    return { localTz: localTz || '', ipTz: ipTz || '', diffHours: null, status: 'unknown' };
  }
  const diffHours = Number(((localOffset - ipOffset) / 60).toFixed(1));
  const absDiff = Math.abs(diffHours);
  const status = absDiff === 0 ? 'match' : absDiff <= 1 ? 'minor_drift' : 'mismatch';
  return { localTz, ipTz, localOffset, ipOffset, diffHours, status };
}

function asTrimmedString(value) {
  return typeof value === 'string' ? value.trim() : '';
}

export function summarizeRdap(data) {
  if (!data || typeof data !== 'object' || Array.isArray(data)) return null;
  const events = Array.isArray(data.events) ? data.events : [];
  const regEvent = events.find((e) => e && typeof e === 'object' && e.eventAction === 'registration');
  const updEvent = events.find((e) => e && typeof e === 'object' && e.eventAction === 'last changed');
  const registered = asTrimmedString(regEvent?.eventDate);
  const lastChanged = asTrimmedString(updEvent?.eventDate);
  const entities = Array.isArray(data.entities) ? data.entities : [];
  let orgName = '';
  for (const ent of entities) {
    const vcard = Array.isArray(ent?.vcardArray?.[1]) ? ent.vcardArray[1] : [];
    const fn = vcard.find((item) => Array.isArray(item) && item[0] === 'fn');
    if (fn && typeof fn[3] === 'string' && fn[3].trim()) {
      orgName = fn[3].trim();
      break;
    }
  }
  return {
    handle: asTrimmedString(data.handle),
    name: asTrimmedString(data.name),
    country: asTrimmedString(data.country),
    type: asTrimmedString(data.type),
    startAddress: asTrimmedString(data.startAddress),
    endAddress: asTrimmedString(data.endAddress),
    orgName,
    registered: registered.slice(0, 10),
    lastChanged: lastChanged.slice(0, 10)
  };
}

export function evaluateHeuristics({ orgClass, ptr, rdap, geoCountry, warp, tzCheck, hasEvidence = true }) {
  const signals = [];
  if (!hasEvidence) {
    return {
      score: null,
      verdict: 'unknown',
      signals: [{ level: 'warn', code: 'insufficient_data', message: 'Public GeoIP/RDAP/PTR lookups all failed or returned empty data' }]
    };
  }

  let riskPoints = 0;

  if (orgClass?.classification === 'hosting_or_cloud') {
    riskPoints += 45;
    signals.push({
      level: 'high',
      code: 'hosting_asn',
      message: `ASN/Org matches hosting or cloud keywords (${orgClass.matchedKeywords.slice(0, 3).join(', ')})`
    });
  }

  if (ptr?.label === 'hosting_ptr') {
    riskPoints += 20;
    signals.push({
      level: 'medium',
      code: 'hosting_ptr',
      message: `Reverse DNS points to a hosting domain (${ptr.hostnames[0]})`
    });
  } else if (ptr?.label === 'residential_ptr' && orgClass?.classification === 'hosting_or_cloud') {
    riskPoints += 25;
    signals.push({
      level: 'high',
      code: 'ptr_org_conflict',
      message: 'Residential-style PTR on a hosting/cloud network (possible broadcast/masked residential IP)'
    });
  }

  if (rdap?.country && geoCountry && rdap.country.toUpperCase() !== geoCountry.toUpperCase()) {
    riskPoints += 15;
    signals.push({
      level: 'medium',
      code: 'geo_rdap_mismatch',
      message: `GeoIP country (${geoCountry}) differs from RDAP registration country (${rdap.country})`
    });
  }

  if (warp && warp !== 'off') {
    riskPoints += 15;
    signals.push({
      level: 'medium',
      code: 'cloudflare_warp',
      message: `Cloudflare WARP active (${warp})`
    });
  }

  if (tzCheck?.status === 'mismatch') {
    riskPoints += 15;
    signals.push({
      level: 'medium',
      code: 'timezone_mismatch',
      message: `Local system timezone (${tzCheck.localTz}) differs from IP timezone (${tzCheck.ipTz}) by ${Math.abs(tzCheck.diffHours)}h`
    });
  }

  const score = Math.max(0, Math.min(100, 100 - riskPoints));
  const verdict = score >= 80 ? 'low_risk' : score >= 50 ? 'caution' : 'high_risk';

  return { score, verdict, signals };
}

async function fetchJson(url, timeoutMs = 5000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      headers: { 'User-Agent': USER_AGENT, Accept: 'application/json' },
      signal: controller.signal
    });
    if (!res.ok) return null;
    return await res.json();
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

async function fetchText(url, timeoutMs = 5000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      headers: { 'User-Agent': USER_AGENT },
      signal: controller.signal
    });
    if (!res.ok) return '';
    return await res.text();
  } catch {
    return '';
  } finally {
    clearTimeout(timer);
  }
}

export async function fetchCloudflareTrace(timeoutMs = 5000) {
  const text = await fetchText('https://1.1.1.1/cdn-cgi/trace', timeoutMs);
  if (!text) return null;
  return parseCloudflareTrace(text);
}

export async function fetchPublicGeo(ip, timeoutMs = 5000) {
  const encoded = encodeURIComponent(ip);
  const ipSb = await fetchJson(`https://api.ip.sb/geoip/${encoded}`, timeoutMs);
  if (ipSb && (ipSb.ip || ipSb.country_code)) {
    return {
      provider: 'ip.sb',
      ip: asTrimmedString(ipSb.ip) || ip,
      countryCode: asTrimmedString(ipSb.country_code),
      country: asTrimmedString(ipSb.country),
      region: asTrimmedString(ipSb.region),
      city: asTrimmedString(ipSb.city),
      asn: ipSb.asn ? `AS${ipSb.asn}` : '',
      org: asTrimmedString(ipSb.asn_organization || ipSb.organization || ipSb.isp),
      timezone: asTrimmedString(ipSb.timezone)
    };
  }
  const ipApi = await fetchJson(`https://ipapi.co/${encoded}/json/`, timeoutMs);
  if (ipApi && !ipApi.error) {
    return {
      provider: 'ipapi.co',
      ip: asTrimmedString(ipApi.ip) || ip,
      countryCode: asTrimmedString(ipApi.country_code),
      country: asTrimmedString(ipApi.country_name),
      region: asTrimmedString(ipApi.region),
      city: asTrimmedString(ipApi.city),
      asn: asTrimmedString(ipApi.asn),
      org: asTrimmedString(ipApi.org),
      timezone: asTrimmedString(ipApi.timezone)
    };
  }
  return null;
}

export async function fetchRdap(ip, timeoutMs = 5000) {
  const raw = await fetchJson(`https://rdap.org/ip/${encodeURIComponent(ip)}`, timeoutMs);
  return summarizeRdap(raw);
}

export async function resolvePtr(ip, timeoutMs = 3000) {
  let timer;
  try {
    const result = await Promise.race([
      dns.reverse(ip),
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error('ptr_timeout')), timeoutMs);
      })
    ]);
    return classifyPtr(result);
  } catch {
    return classifyPtr([]);
  } finally {
    clearTimeout(timer);
  }
}

export async function probeAiEndpoints(timeoutMs = 5000) {
  return Promise.all(
    AI_ENDPOINTS.map(async (ep) => {
      const started = performance.now();
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);
      try {
        const res = await fetch(ep.url, {
          method: 'GET',
          redirect: 'manual',
          headers: { 'User-Agent': USER_AGENT },
          signal: controller.signal
        });
        const rttMs = Math.round(performance.now() - started);
        return {
          id: ep.id,
          name: ep.name,
          reachable: true,
          status: res.status,
          rttMs
        };
      } catch (err) {
        const rttMs = Math.round(performance.now() - started);
        return {
          id: ep.id,
          name: ep.name,
          reachable: false,
          status: 0,
          rttMs,
          error: err?.name === 'AbortError' ? 'timeout' : 'network_error'
        };
      } finally {
        clearTimeout(timer);
      }
    })
  );
}

export async function inspectIp(targetIp, options = {}) {
  const { isSelf = false, trace = null, checkAi = false } = options;
  const [geo, rdap, ptr, aiProbes] = await Promise.all([
    fetchPublicGeo(targetIp),
    fetchRdap(targetIp),
    resolvePtr(targetIp),
    checkAi ? probeAiEndpoints() : Promise.resolve([])
  ]);

  const orgText = geo?.org || rdap?.orgName || rdap?.name || '';
  const asnText = geo?.asn || '';
  const orgClass = detectOrgClass(orgText, asnText);
  const localTz = isSelf ? Intl.DateTimeFormat().resolvedOptions().timeZone : '';
  const tzCheck = isSelf ? compareTimezones(localTz, geo?.timezone || '') : null;
  const warp = isSelf ? trace?.warp || 'off' : '';
  const hasEvidence = Boolean(geo || rdap || ptr.hostnames.length > 0);

  const assessment = evaluateHeuristics({
    orgClass,
    ptr,
    rdap,
    geoCountry: geo?.countryCode || trace?.loc || '',
    warp,
    tzCheck,
    hasEvidence
  });

  return {
    ip: targetIp,
    isSelf,
    checkedAt: new Date().toISOString(),
    geo: geo || {
      provider: 'fallback',
      ip: targetIp,
      countryCode: trace?.loc || '',
      country: '',
      region: '',
      city: '',
      asn: '',
      org: '',
      timezone: ''
    },
    rdap,
    ptr,
    trace: isSelf && trace ? { colo: trace.colo || '', loc: trace.loc || '', warp: trace.warp || '', tls: trace.tls || '', http: trace.http || '' } : null,
    timezone: tzCheck,
    orgClass,
    assessment,
    aiProbes
  };
}
