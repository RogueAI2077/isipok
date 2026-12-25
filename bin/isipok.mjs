#!/usr/bin/env node
import { fetchCloudflareTrace, inspectIp, isValidIp, maskReport } from '../src/inspect.mjs';
import { formatBatchReport, formatSingleReport } from '../src/format.mjs';

const MAX_BATCH_IPS = 10;

const HELP_TEXT = `isipok — Lightweight IP purity, RDAP & AI exit diagnostics CLI

Usage:
  isipok [options] [ip1 ip2 ...]

Options:
  --mask        Mask last two octets (x.x.*.*) and PTR host prefix for safe sharing
  --json        Output structured JSON
  --no-ai       Skip AI endpoint latency/reachability probes in self-check mode
  --no-color    Disable ANSI colors
  -h, --help    Show help
  -v, --version Show version

Examples:
  isipok
  isipok --mask
  isipok 1.1.1.1 8.8.8.8
  isipok --json --mask 1.1.1.1

Full web forensics (8-source cross-check, batch PK, Claude audit, DNS/WebRTC):
  https://isipok.com/?utm_source=github&utm_medium=cli
`;

function parseArgs(argv) {
  const opts = { mask: false, json: false, checkAi: true, useColor: process.stdout.isTTY !== false, help: false, version: false, ips: [] };
  for (const arg of argv) {
    if (arg === '-h' || arg === '--help') opts.help = true;
    else if (arg === '-v' || arg === '--version') opts.version = true;
    else if (arg === '--mask') opts.mask = true;
    else if (arg === '--json') opts.json = true;
    else if (arg === '--no-ai') opts.checkAi = false;
    else if (arg === '--no-color') opts.useColor = false;
    else if (arg.startsWith('-')) {
      throw new Error(`Unknown option: ${arg}`);
    } else {
      opts.ips.push(arg.trim());
    }
  }
  return opts;
}

async function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`Error: ${err.message}\nRun "isipok --help" for usage.`);
    process.exit(2);
  }

  if (opts.help) {
    console.log(HELP_TEXT);
    return;
  }
  if (opts.version) {
    console.log('isipok 1.0.0');
    return;
  }

  if (opts.ips.length > 0) {
    if (opts.ips.length > MAX_BATCH_IPS) {
      console.error(`Error: at most ${MAX_BATCH_IPS} IP addresses per batch (received ${opts.ips.length}).`);
      process.exit(2);
    }
    const invalid = opts.ips.filter((ip) => !isValidIp(ip));
    if (invalid.length > 0) {
      console.error(`Invalid IP address(es): ${invalid.join(', ')}`);
      process.exit(2);
    }
    const reports = await Promise.all(opts.ips.map((ip) => inspectIp(ip, { isSelf: false, checkAi: false })));
    if (opts.json) {
      const out = opts.mask ? reports.map(maskReport) : reports;
      console.log(JSON.stringify(out.length === 1 ? out[0] : out, null, 2));
      return;
    }
    if (reports.length === 1) {
      console.log(formatSingleReport(reports[0], opts));
    } else {
      console.log(formatBatchReport(reports, opts));
    }
    return;
  }

  const trace = await fetchCloudflareTrace();
  if (!trace || !isValidIp(trace.ip)) {
    console.error('Could not detect current egress IP via public trace endpoint. Please pass an IP explicitly, e.g. "isipok 1.1.1.1".');
    process.exit(1);
  }

  const report = await inspectIp(trace.ip, { isSelf: true, trace, checkAi: opts.checkAi });
  if (opts.json) {
    console.log(JSON.stringify(opts.mask ? maskReport(report) : report, null, 2));
    return;
  }
  console.log(formatSingleReport(report, opts));
}

main().catch((err) => {
  console.error(`Unexpected error: ${err?.message || err}`);
  process.exit(1);
});
