import { maskReport } from './inspect.mjs';

const ANSI = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  red: '\x1b[31m',
  green: '\x1b[32m',
  yellow: '\x1b[33m',
  cyan: '\x1b[36m'
};

function color(useColor, code, text) {
  return useColor ? `${code}${text}${ANSI.reset}` : text;
}

function verdictText(verdict, useColor) {
  if (verdict === 'low_risk') return color(useColor, ANSI.green + ANSI.bold, 'LOW RISK (Local Heuristic)');
  if (verdict === 'caution') return color(useColor, ANSI.yellow + ANSI.bold, 'CAUTION (Mixed Signals)');
  if (verdict === 'unknown') return color(useColor, ANSI.dim + ANSI.bold, 'UNKNOWN (Insufficient Public Data)');
  return color(useColor, ANSI.red + ANSI.bold, 'HIGH RISK (Datacenter / Conflict Signals)');
}

export function formatSingleReport(rawReport, options = {}) {
  const { mask = false, useColor = true } = options;
  const report = mask ? maskReport(rawReport) : rawReport;
  const location = [report.geo.countryCode, report.geo.region, report.geo.city].filter(Boolean).join(' · ') || 'Unknown';
  const lines = [];

  lines.push(color(useColor, ANSI.bold + ANSI.cyan, 'ISIPOK CLI · Lightweight IP Purity & AI Exit Check'));
  lines.push(color(useColor, ANSI.dim, '─'.repeat(56)));
  lines.push(`IP Address   : ${color(useColor, ANSI.bold, report.ip)}${report.isSelf ? ' (current egress)' : ''}`);
  lines.push(`Location     : ${location}`);
  lines.push(`ASN / Org    : ${[report.geo.asn, report.geo.org].filter(Boolean).join(' ') || 'Unknown'}`);
  lines.push(`Network Type : ${report.orgClass.classification}`);
  lines.push(`Reverse DNS  : ${report.ptr.hostnames[0] || 'None'} (${report.ptr.label})`);

  if (report.rdap) {
    const rdapSummary = [
      report.rdap.name || report.rdap.handle,
      report.rdap.country ? `RDAP=${report.rdap.country}` : '',
      report.rdap.registered ? `reg=${report.rdap.registered}` : '',
      report.rdap.lastChanged ? `upd=${report.rdap.lastChanged}` : ''
    ].filter(Boolean).join(' · ');
    lines.push(`RDAP Record  : ${rdapSummary || 'Available'}`);
  }

  if (report.trace) {
    lines.push(`CF Edge      : colo=${report.trace.colo || '-'} · warp=${report.trace.warp || '-'} · ${report.trace.http || ''} ${report.trace.tls || ''}`.trim());
  }

  if (report.timezone && report.timezone.localTz) {
    const diffLabel = report.timezone.diffHours === null
      ? 'unknown'
      : report.timezone.diffHours === 0
        ? 'exact match'
        : `diff ${report.timezone.diffHours > 0 ? '+' : ''}${report.timezone.diffHours}h`;
    lines.push(`Timezone     : local=${report.timezone.localTz} vs ip=${report.timezone.ipTz || '-'} (${diffLabel})`);
  }

  lines.push(color(useColor, ANSI.dim, '─'.repeat(56)));
  const scoreDisplay = report.assessment.score === null ? 'N/A' : `${report.assessment.score}/100`;
  lines.push(`Local Score  : ${scoreDisplay}  ${verdictText(report.assessment.verdict, useColor)}`);

  if (report.assessment.signals.length > 0) {
    lines.push('Signals      :');
    for (const sig of report.assessment.signals) {
      const badge = sig.level === 'high' ? color(useColor, ANSI.red, '[HIGH]') : color(useColor, ANSI.yellow, '[WARN]');
      lines.push(`  ${badge} ${sig.message}`);
    }
  } else {
    lines.push('Signals      : No obvious hosting/mismatch flags in local public records.');
  }

  if (report.aiProbes && report.aiProbes.length > 0) {
    lines.push(color(useColor, ANSI.dim, '─'.repeat(56)));
    lines.push('AI Endpoints :');
    for (const p of report.aiProbes) {
      const state = p.reachable
        ? color(useColor, p.status >= 400 && p.status !== 401 && p.status !== 404 ? ANSI.yellow : ANSI.green, `HTTP ${p.status}`)
        : color(useColor, ANSI.red, p.error || 'unreachable');
      lines.push(`  - ${p.name.padEnd(15)} ${state.padEnd(useColor ? 20 : 12)} ${p.rttMs} ms`);
    }
  }

  lines.push(color(useColor, ANSI.dim, '─'.repeat(56)));
  lines.push('Full 8-source forensics, blacklist matrix & Claude audit:');
  lines.push(color(useColor, ANSI.cyan, 'https://isipok.com/?utm_source=github&utm_medium=cli'));
  return lines.join('\n');
}

export function formatBatchReport(rawReports, options = {}) {
  const { mask = false, useColor = true } = options;
  const reports = mask ? rawReports.map(maskReport) : rawReports;
  const lines = [];
  lines.push(color(useColor, ANSI.bold + ANSI.cyan, `ISIPOK CLI · Batch IP Comparison (${reports.length} IPs)`));
  lines.push(color(useColor, ANSI.dim, '─'.repeat(86)));
  lines.push(`${'IP'.padEnd(18)} ${'Score'.padEnd(7)} ${'Loc'.padEnd(6)} ${'RDAP'.padEnd(6)} ${'Type'.padEnd(18)} Org`);
  lines.push(color(useColor, ANSI.dim, '─'.repeat(86)));

  const sorted = [...reports].sort((a, b) => (b.assessment.score ?? -1) - (a.assessment.score ?? -1));
  for (const r of sorted) {
    const ipStr = r.ip.padEnd(18);
    const scoreStr = (r.assessment.score === null ? 'N/A' : `${r.assessment.score}/100`).padEnd(7);
    const locStr = (r.geo.countryCode || '-').padEnd(6);
    const rdapStr = (r.rdap?.country || '-').padEnd(6);
    const typeStr = (r.orgClass.classification || '-').slice(0, 17).padEnd(18);
    const orgStr = [r.geo.asn, r.geo.org].filter(Boolean).join(' ').slice(0, 32) || '-';
    lines.push(`${ipStr} ${scoreStr} ${locStr} ${rdapStr} ${typeStr} ${orgStr}`);
  }

  lines.push(color(useColor, ANSI.dim, '─'.repeat(86)));
  lines.push('Need deep multi-source batch PK leaderboard? https://isipok.com/batch?utm_source=github&utm_medium=cli');
  return lines.join('\n');
}
