// Correlation of CVE candidates for open ports, after the scan.
// The only source is the online lookup (src/cve-online.mjs: NVD API 2.0 + FIRST EPSS), by the product and
// version observed in the banner or declared in the inventory. A port without a known product and
// version gets no candidates. The module executes NOTHING; a candidate is a hypothesis to verify.

// The "pN" suffix of portable OpenSSH versions becomes an extra component: 9.3p2 → [9,3,2],
// so that 9.3p2 is distinguished from 9.3p1 (otherwise it would read as 9.3 and yield false candidates).
export function pv(value) {
  const match = String(value || '').match(/(\d+(?:\.\d+)*)(?:p(\d+))?/);
  if (!match) return null;
  const parts = match[1].split('.').map(Number);
  return match[2] ? [...parts, Number(match[2])] : parts;
}
export function vcmp(a, b) {
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const d = (a[i] || 0) - (b[i] || 0);
    if (d) return d < 0 ? -1 : 1;
  }
  return 0;
}
// correlate(openResults, attachments, lookups): CVE candidates of OPEN ports, from the lookupCves
// (NVD live) results matching the port's product and version (the declared inventory takes precedence).
export function correlate(openResults = [], attachments = [], lookups = []) {
  const declared = new Map();
  for (const a of attachments) if (a?.type === 'inventory') declared.set(a.port, { service: a.service, version: a.version });
  const findings = [];
  for (const r of openResults) {
    if (r.state !== 'open') continue;
    const inv = declared.get(r.port);
    const product = inv?.service || r.product, observed = inv?.version || r.version;
    const live = product && observed && lookups.find(l => !l.error && l.product?.toLowerCase() === String(product).toLowerCase() && l.version === observed);
    if (!live) continue;
    for (const f of live.findings) findings.push({ ...f, port: r.port, product: live.product, version: live.version, online: true,
      source: `NVD live · ${inv ? 'versiune din inventar' : 'versiune din banner'}`,
      match: `versiunea ${live.version} în intervalul afectat din NVD (${f.affects}); de confirmat` });
  }
  // Priority: KEV first, then CVSS, then EPSS.
  findings.sort((a, b) => Number(b.kev) - Number(a.kev) || b.cvss - a.cvss || (b.epss ?? 0) - (a.epss ?? 0));
  const top = findings.slice(0, 100);
  const summary = {
    ports_open: openResults.filter(r => r.state === 'open').length,
    ports_with_cve: new Set(top.map(f => f.port)).size,
    candidates: findings.length,
    kev: top.filter(f => f.kev).length,
    critical: top.filter(f => f.severity === 'Critic').length,
    online: findings.length,
  };
  return { summary, findings: top, truncated: findings.length - top.length };
}
