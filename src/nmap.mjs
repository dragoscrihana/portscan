// Half-open (SYN) scan engine via nmap.
// Node cannot send raw SYN packets (on Windows, sending raw TCP has been blocked
// since XP SP2). nmap does it through Npcap, at the link layer. Here we only launch it on an
// already-validated target (private/loopback, in the allowlist) and parse its XML into the PortScope format.
// No evasion arguments (no -D decoys, -f, --spoof-mac, -T0): only -sS + the ports.
import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import path from 'node:path';

// Order: explicit NMAP_PATH, then the standard Windows installer locations
// (the installer does not always add nmap to PATH), then "nmap" from PATH.
function locateNmap() {
  if (process.env.NMAP_PATH) return process.env.NMAP_PATH;
  if (process.platform === 'win32') {
    for (const base of [process.env['ProgramFiles(x86)'], process.env.ProgramFiles]) {
      const candidate = base && path.join(base, 'Nmap', 'nmap.exe');
      if (candidate && existsSync(candidate)) return candidate;
    }
  }
  return 'nmap';
}
const NMAP = locateNmap();

// The only nmap engine exposed: half-open SYN. We do NOT include evasion arguments
// (decoys, fragmentation, spoofing, aggressive timing).
export const NMAP_FLAGS = { syn: '-sS' };

export function nmapAvailable(request = spawn) {
  return new Promise(resolve => {
    try {
      const child = request(NMAP, ['--version'], { windowsHide: true });
      let out = '';
      child.stdout?.on('data', c => out += c);
      child.on('error', () => resolve(false));
      child.on('close', code => resolve(code === 0 && /Nmap version/i.test(out) ? out.split('\n')[0].trim() : false));
    } catch { resolve(false); }
  });
}

// Compacts a sorted port list into the nmap "-p" specification (e.g. "22,80,1000-2000"),
// so the argument stays short even for 1-65535.
export function toPortSpec(ports) {
  const sorted = [...ports].sort((a, b) => a - b);
  const parts = [];
  let start = sorted[0], prev = sorted[0];
  for (let i = 1; i <= sorted.length; i++) {
    const p = sorted[i];
    if (p === prev + 1) { prev = p; continue; }
    parts.push(start === prev ? `${start}` : `${start}-${prev}`);
    start = prev = p;
  }
  return parts.join(',');
}

// nmap -sS reports real states: open, closed, filtered (and open|filtered). We map them onto the
// PortScope model (open/closed/inconclusive), keeping the exact state in the evidence.
function mapState(nmapState) {
  if (nmapState === 'open') return 'open';
  if (nmapState === 'closed') return 'closed';
  return 'inconclusive'; // filtered, open|filtered, closed|filtered, unfiltered
}

function row(port, nmapState, reason, serviceHint, svcName, engine, flag) {
  return {
    port, protocol: 'tcp', state: mapState(nmapState),
    evidence: `nmap ${flag}: ${nmapState} (${reason})`, latency_ms: 0,
    service: serviceHint?.(port) || svcName || 'Necunoscut',
    confidence: `Scanare nmap ${flag} (TCP). Numele serviciului este ipoteză după port, neconfirmat.`,
    engine, nmap_state: nmapState, nmap_reason: reason,
  };
}
// nmap does not list every port in the XML: it compresses the dominant state into an <extraports>
// (e.g. "closed", count=9970). We expand that summary to the requested but unlisted ports,
// so every port has a state instead of partial results.
function parse(xml, serviceHint, requested = [], engine = 'syn', flag = '-sS') {
  const results = [], seen = new Set();
  const portRe = /<port\s+protocol="tcp"\s+portid="(\d+)">(.*?)<\/port>/gs;
  let m;
  while ((m = portRe.exec(xml))) {
    const port = Number(m[1]), inner = m[2];
    const st = /<state\s+state="([^"]+)"(?:\s+reason="([^"]+)")?/.exec(inner);
    if (!st) continue;
    const svc = /<service\s+name="([^"]+)"/.exec(inner);
    results.push(row(port, st[1], st[2] || 'fără motiv', serviceHint, svc?.[1], engine, flag));
    seen.add(port);
  }
  const remaining = requested.filter(p => !seen.has(p));
  if (remaining.length) {
    const extra = [...xml.matchAll(/<extraports\s+state="([^"]+)"\s+count="(\d+)"/g)].map(e => ({ state: e[1], count: Number(e[2]) }));
    for (const port of remaining) {
      if (extra.length === 1) results.push(row(port, extra[0].state, 'extraports', serviceHint, null, engine, flag));
      else results.push(row(port, 'filtered', extra.length ? 'extraports mixte: ' + extra.map(e => `${e.state}×${e.count}`).join(', ') : 'neraportat de nmap', serviceHint, null, engine, flag));
    }
  }
  return results;
}

// nmapScan({engine, target, ports, signal, maxRetries, serviceHint}) -> PortScope results.
// engine: 'syn'. Runs a single nmap process on the given batch; for several
// "agents", the runner calls the function once per disjoint batch, in parallel.
export function nmapScan({ engine = 'syn', target, ports, signal, maxRetries = 1, serviceHint, request = spawn }) {
  const flag = NMAP_FLAGS[engine] || NMAP_FLAGS.syn;
  return new Promise((resolve, reject) => {
    if (!ports.length) return resolve([]);
    const args = [flag, '-n', '-Pn', '--max-retries', String(maxRetries), '-p', toPortSpec(ports), '-oX', '-', target];
    const child = request(NMAP, args, { windowsHide: true });
    const chunks = []; let err = '';
    const onAbort = () => child.kill();
    if (signal) { if (signal.aborted) { child.kill(); return reject(new Error('Anulat.')); } signal.addEventListener('abort', onAbort, { once: true }); }
    child.stdout.on('data', c => chunks.push(c));
    child.stderr.on('data', c => err += c);
    child.on('error', e => { signal?.removeEventListener('abort', onAbort); reject(new Error('nmap nu a putut porni: ' + e.message)); });
    child.on('close', code => {
      signal?.removeEventListener('abort', onAbort);
      if (signal?.aborted) return reject(new Error('Anulat.'));
      const xml = Buffer.concat(chunks).toString('utf8');
      if (code !== 0 || !xml.includes('<nmaprun')) {
        if (/requires? (?:r00t|root|administrator)|Operation not permitted|Npcap|dnet:|only works if you are root/i.test(err))
          return reject(new Error('Scanarea ' + flag + ' necesită privilegii (Administrator) și Npcap. Rulează serverul ca Administrator sau folosește motorul TCP connect.'));
        return reject(new Error('nmap a eșuat (cod ' + code + '). ' + err.split('\n')[0]));
      }
      resolve(parse(xml, serviceHint, ports, engine, flag));
    });
  });
}
// Backward-compatible alias for the SYN scan.
export const synScan = opts => nmapScan({ ...opts, engine: 'syn' });
