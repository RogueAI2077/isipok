import test from 'node:test';
import assert from 'node:assert/strict';
import {
  classifyPtr,
  compareTimezones,
  detectOrgClass,
  evaluateHeuristics,
  isValidIp,
  maskIp,
  maskReport,
  parseCloudflareTrace,
  summarizeRdap
} from '../src/inspect.mjs';
import { formatBatchReport, formatSingleReport } from '../src/format.mjs';

test('isValidIp validates IPv4 and IPv6 strictly via net.isIP', () => {
  assert.equal(isValidIp('203.0.113.11'), true);
  assert.equal(isValidIp('198.51.100.91'), true);
  assert.equal(isValidIp('2001:db8::1'), true);
  assert.equal(isValidIp('2001:db8::1::2'), false);
  assert.equal(isValidIp('999.1.1.1'), false);
  assert.equal(isValidIp('not-an-ip'), false);
  assert.equal(isValidIp(''), false);
});

test('maskIp and maskReport strip IP and PTR prefixes across nested fields', () => {
  assert.equal(maskIp('203.0.113.11'), '203.0.*.*');
  assert.equal(maskIp('2001:db8::1'), '2001:db8:*:*:*');

  const raw = {
    ip: '203.0.113.11',
    geo: { ip: '203.0.113.11', countryCode: 'GB', org: 'Example Hosting' },
    rdap: { name: 'TEST', country: 'CZ', startAddress: '203.0.113.0', endAddress: '203.0.113.255' },
    ptr: { label: 'hosting_ptr', hostnames: ['203-0-113-11.cloud.example.net'] },
    orgClass: { classification: 'hosting_or_cloud', matchedKeywords: ['hosting'] },
    assessment: {
      score: 35,
      verdict: 'high_risk',
      signals: [{ level: 'medium', code: 'hosting_ptr', message: 'Reverse DNS points to a hosting domain (203-0-113-11.cloud.example.net)' }]
    }
  };
  const masked = maskReport(raw);
  const serialized = JSON.stringify(masked);
  assert.ok(!serialized.includes('203.0.113.11'));
  assert.ok(!serialized.includes('203-0-113-11'));
  assert.equal(masked.geo.ip, '203.0.*.*');
  assert.equal(masked.ptr.hostnames[0], '[masked].example.net');
});

test('parseCloudflareTrace parses key=value pairs', () => {
  const parsed = parseCloudflareTrace('fl=123\nip=203.0.113.11\nloc=US\nwarp=off\ncolo=LAX\n');
  assert.equal(parsed.ip, '203.0.113.11');
  assert.equal(parsed.loc, 'US');
  assert.equal(parsed.warp, 'off');
  assert.equal(parsed.colo, 'LAX');
});

test('summarizeRdap handles malformed event dates safely', () => {
  const rdap = summarizeRdap({
    handle: 'NET-TEST',
    name: 'EXAMPLE-NET',
    country: 'CZ',
    events: [{ eventAction: 'registration', eventDate: 12345 }, { eventAction: 'last changed', eventDate: null }]
  });
  assert.equal(rdap.registered, '');
  assert.equal(rdap.lastChanged, '');
});

test('evaluateHeuristics returns unknown when no public evidence is available', () => {
  const empty = evaluateHeuristics({
    orgClass: { classification: 'unknown', matchedKeywords: [] },
    ptr: { label: 'none', hostnames: [] },
    rdap: null,
    geoCountry: '',
    warp: 'off',
    tzCheck: null,
    hasEvidence: false
  });
  assert.equal(empty.score, null);
  assert.equal(empty.verdict, 'unknown');
});

test('detectOrgClass and classifyPtr catch masked datacenter IPs', () => {
  const orgClass = detectOrgClass('Datacamp Limited', 'AS212238');
  assert.equal(orgClass.classification, 'hosting_or_cloud');

  const ptr = classifyPtr(['host-203-0-113-11.res.example.co.uk']);
  assert.equal(ptr.label, 'residential_ptr');

  const rdap = summarizeRdap({
    handle: 'NET-TEST',
    name: 'DATACAMP-EU',
    country: 'CZ',
    events: [{ eventAction: 'registration', eventDate: '2024-01-10T00:00:00Z' }]
  });
  const tz = compareTimezones('Asia/Shanghai', 'Europe/London', new Date('2026-12-25T12:00:00Z'));
  assert.equal(tz.status, 'mismatch');
  assert.equal(tz.diffHours, 8);

  const result = evaluateHeuristics({ orgClass, ptr, rdap, geoCountry: 'GB', warp: 'off', tzCheck: tz, hasEvidence: true });
  assert.equal(result.verdict, 'high_risk');
  assert.ok(result.score <= 25);
  assert.ok(result.signals.some((s) => s.code === 'ptr_org_conflict'));
  assert.ok(result.signals.some((s) => s.code === 'geo_rdap_mismatch'));
  assert.ok(result.signals.some((s) => s.code === 'timezone_mismatch'));
});

test('formatters render masked single and batch output cleanly', () => {
  const sample = {
    ip: '198.51.100.91',
    isSelf: true,
    checkedAt: '2026-12-25T12:00:00.000Z',
    geo: { ip: '198.51.100.91', countryCode: 'US', region: 'California', city: 'Los Angeles', asn: 'AS7922', org: 'Comcast Cable', timezone: 'America/Los_Angeles' },
    rdap: { name: 'COMCAST', country: 'US', registered: '2018-05-01', lastChanged: '2025-03-01' },
    ptr: { label: 'residential_ptr', hostnames: ['c-198-51-100-91.hsd1.ca.comcast.net'] },
    trace: { colo: 'LAX', loc: 'US', warp: 'off', tls: 'TLSv1.3', http: 'http/2' },
    timezone: { localTz: 'America/Los_Angeles', ipTz: 'America/Los_Angeles', diffHours: 0, status: 'match' },
    orgClass: { classification: 'isp_or_non_cloud', matchedKeywords: [] },
    assessment: { score: 100, verdict: 'low_risk', signals: [] },
    aiProbes: [{ id: 'claude-web', name: 'Claude Web', reachable: true, status: 200, rttMs: 112 }]
  };

  const single = formatSingleReport(sample, { mask: true, useColor: false });
  assert.ok(single.includes('198.51.*.*'));
  assert.ok(!single.includes('198.51.100.91'));
  assert.ok(!single.includes('198-51-100-91'));
  assert.ok(single.includes('100/100'));

  const batch = formatBatchReport([sample], { mask: true, useColor: false });
  assert.ok(batch.includes('198.51.*.*'));
  assert.ok(batch.includes('Batch IP Comparison'));
});
