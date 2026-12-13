// Banner grabbing for OPEN TCP ports, after the scan.
// Steps, on the same already-validated target:
//   1. TCP connection and passive listening (SSH, FTP, SMTP, POP3, IMAP, MySQL speak first);
//   2. if the service stays silent, a single harmless request: HEAD / HTTP/1.0 or, for Redis, INFO server;
//   3. if it still does not answer, the same HTTP request over TLS (HTTPS on non-standard ports).
// At most MAX_BYTES are read; no credentials are sent and no commands that modify the target are run.
import net from 'node:net';
import tls from 'node:tls';

const MAX_BYTES = 4096;
const REDIS_PORTS = new Set([6379, 6380]);
const TLS_FIRST = new Set([443, 8443, 993, 995, 465, 636]);

// Reads from an already-created socket: waits passively for data, optionally sends a request.
function exchange(socket, { send, passiveMs, replyMs, signal, secure = false, connectMs = 2000 }) {
  return new Promise(resolve => {
    const chunks = []; let size = 0, done = false, timer = null, sent = false, passive = true;
    const finish = error => {
      if (done) return; done = true; clearTimeout(timer);
      signal?.removeEventListener('abort', onAbort); socket.destroy();
      resolve({ data: Buffer.concat(chunks), error, passive });
    };
    const onAbort = () => finish('cancelled');
    if (signal?.aborted) return finish('cancelled');
    signal?.addEventListener('abort', onAbort, { once: true });
    const arm = (ms, fn = onIdle) => { clearTimeout(timer); timer = setTimeout(fn, ms); };
    const onIdle = () => {
      if (size || sent || !send) return finish(size ? null : 'timeout');
      sent = true; passive = false; socket.write(send); arm(replyMs);
    };
    arm(connectMs, () => finish('timeout la conectare'));
    socket.on('data', d => {
      chunks.push(d); size += d.length;
      if (size >= MAX_BYTES) return finish(null);
      arm(150); // wait a little longer for the rest of the reply (e.g. multi-line banners)
    });
    socket.once('error', e => finish(e.code || 'eroare'));
    socket.once('end', () => finish(size ? null : 'închis fără date'));
    socket.once('close', () => finish(size ? null : 'închis fără date'));
    // With TLS the request is sent only after the handshake; with plain TCP, after connecting.
    socket.once(secure ? 'secureConnect' : 'connect', () => (passiveMs === 0 ? onIdle() : arm(passiveMs)));
  });
}

function httpRequest(target) {
  const host = net.isIPv6(target) ? `[${target}]` : target;
  return `HEAD / HTTP/1.0\r\nHost: ${host}\r\nUser-Agent: PortScope\r\n\r\n`;
}

// grabBanner(target, port, {signal, timeout}) -> {banner, raw, probe, tls, error}
export async function grabBanner(target, port, { signal, timeout = 1500, connect = net.connect, tlsConnect = tls.connect } = {}) {
  const http = httpRequest(target);
  const plainProbe = REDIS_PORTS.has(port) ? { name: 'redis INFO', send: 'INFO server\r\n' } : { name: 'HTTP HEAD', send: http };
  const attempts = [];
  // Passive + request on the same connection: `passive` tells whether the reply arrived before the request.
  const runPlain = async () => {
    const s = connect({ host: target, port });
    const r = await exchange(s, { send: plainProbe.send, passiveMs: timeout, replyMs: timeout, signal });
    return { ...r, probe: r.passive ? 'pasiv' : plainProbe.name, tls: false };
  };
  const runTls = async () => {
    // The certificate is not validated: we only care what the service announces, not whether to trust it.
    const s = tlsConnect({ host: target, port, rejectUnauthorized: false });
    let cert = null;
    s.once('secureConnect', () => { try { cert = s.getPeerCertificate()?.subject?.CN || null; } catch { /* no certificate */ } });
    const r = await exchange(s, { send: http, passiveMs: 0, replyMs: timeout, signal, secure: true });
    return { ...r, probe: 'TLS + HTTP HEAD', tls: true, cert };
  };
  const order = TLS_FIRST.has(port) ? [runTls, runPlain] : [runPlain, runTls];
  for (const step of order) {
    if (signal?.aborted) break;
    const r = await step();
    attempts.push(`${r.probe}: ${r.data.length ? r.data.length + ' octeți' : r.error}`);
    if (r.data.length) return { banner: printable(r.data), raw: r.data, probe: r.probe, tls: r.tls, cert: r.cert || null, attempts };
    if (r.error === 'cancelled') break;
  }
  return { banner: null, raw: Buffer.alloc(0), probe: null, tls: false, cert: null, attempts };
}

// Displayable text: keeps printable ASCII, everything else becomes ".", at most 512 characters.
export function printable(buf) {
  return buf.toString('latin1').replace(/\r\n/g, '\n').replace(/[^\x20-\x7e\n]/g, '.').replace(/\n{2,}/g, '\n').trim().slice(0, 512);
}

const HTTP_SERVERS = [
  [/^Apache(?:\/([\d.]+))?/i, 'Apache httpd'],
  [/^nginx(?:\/([\d.]+))?/i, 'nginx'],
  [/^Microsoft-IIS(?:\/([\d.]+))?/i, 'Microsoft IIS'],
  [/^Microsoft-HTTPAPI(?:\/([\d.]+))?/i, 'Microsoft HTTPAPI'],
  [/^lighttpd(?:\/([\d.]+))?/i, 'lighttpd'],
  [/^Caddy/i, 'Caddy'],
  [/^Jetty\(([\d.]+)/i, 'Jetty'],
];
const FTP_SERVERS = [
  [/vsFTPd ([\d.]+)/i, 'vsftpd'],
  [/ProFTPD ([\d.]+)/i, 'ProFTPD'],
  [/FileZilla Server(?: version)? ([\d.]+)/i, 'FileZilla Server'],
  [/Pure-FTPd/i, 'Pure-FTPd'],
  [/Microsoft FTP Service/i, 'Microsoft FTP'],
];
const SMTP_SERVERS = [[/Postfix/i, 'Postfix'], [/Exim ([\d.]+)/i, 'Exim'], [/Microsoft ESMTP/i, 'Microsoft Exchange SMTP'], [/Sendmail ([\d.]+)/i, 'Sendmail']];

function pick(list, text) {
  for (const [re, product] of list) { const m = re.exec(text); if (m) return { product, version: m[1] || null }; }
  return { product: null, version: null };
}

// identify({raw, tls}) -> {service, product, version}, or null if the banner is not recognized.
export function identify({ raw, tls: overTls = false }) {
  if (!raw?.length) return null;
  const text = raw.toString('latin1');
  // MySQL / MariaDB: binary greeting packet, protocol 10, NUL-terminated version.
  if (raw.length > 5 && raw[4] === 0x0a) {
    const end = raw.indexOf(0, 5);
    const v = raw.subarray(5, end > 5 ? end : Math.min(raw.length, 40)).toString('latin1');
    if (/^\d+\.\d+\.\d+/.test(v)) {
      const maria = /mariadb/i.test(v);
      return { service: 'MySQL', product: maria ? 'MariaDB' : 'MySQL', version: maria ? (v.match(/(\d+\.\d+\.\d+)-MariaDB/i)?.[1] || v) : v.match(/^[\d.]+/)[0] };
    }
  }
  if (raw.length > 5 && raw[4] === 0xff && /mysql|mariadb|is not allowed to connect/i.test(text)) return { service: 'MySQL', product: 'MySQL / MariaDB', version: null };
  let m;
  if ((m = /^SSH-([\d.]+)-(\S+)/.exec(text))) {
    const sw = m[2]; const os = /^OpenSSH_([\w.]+)/.exec(sw);
    if (os) return { service: 'SSH', product: 'OpenSSH', version: os[1] };
    const dropbear = /^dropbear_([\d.]+)/i.exec(sw);
    if (dropbear) return { service: 'SSH', product: 'Dropbear', version: dropbear[1] };
    return { service: 'SSH', product: sw.replace(/_/g, ' '), version: null };
  }
  if (/^HTTP\/\d/.test(text)) {
    const server = /^Server:\s*(.+)$/im.exec(text)?.[1]?.trim();
    const { product, version } = server ? pick(HTTP_SERVERS, server) : { product: null, version: null };
    return { service: overTls ? 'HTTPS' : 'HTTP', product: product || server || null, version };
  }
  if ((m = /redis_version:([\d.]+)/.exec(text))) return { service: 'Redis', product: 'Redis', version: m[1] };
  if (/^-(NOAUTH|ERR|DENIED)/.test(text)) return { service: 'Redis', product: 'Redis', version: null };
  if (/^220[ -]/.test(text)) {
    if (/E?SMTP|Postfix|Exim|Sendmail|mail/i.test(text)) return { service: 'SMTP', ...pick(SMTP_SERVERS, text) };
    if (/FTP/i.test(text)) return { service: 'FTP', ...pick(FTP_SERVERS, text) };
    return { service: 'FTP sau SMTP', product: null, version: null };
  }
  if (/^\+OK/.test(text)) return { service: 'POP3', product: /Dovecot/i.test(text) ? 'Dovecot' : null, version: null };
  if (/^\* OK/.test(text)) return { service: 'IMAP', product: /Dovecot/i.test(text) ? 'Dovecot' : null, version: null };
  if (/^RFB \d{3}\.\d{3}/.test(text)) return { service: 'VNC', product: null, version: text.slice(4, 11) };
  return null;
}

// enrich(result, grab): applies the banner and the identification to an open result.
export function enrich(result, grab) {
  const id = identify(grab);
  const out = { ...result, banner: grab.banner, banner_probe: grab.probe, banner_attempts: grab.attempts };
  if (grab.cert) out.tls_cert_cn = grab.cert;
  if (!grab.banner) {
    out.confidence = 'Ipoteză după numărul portului; serviciul nu a trimis niciun banner (' + grab.attempts.join('; ') + ').';
    return out;
  }
  if (!id) {
    out.service_verified = false;
    out.confidence = `Banner primit (${grab.probe}), dar nerecunoscut; numele rămâne ipoteză după port.`;
    return out;
  }
  out.port_hint = result.service;
  out.service = id.product ? `${id.service} · ${id.product}${id.version ? ' ' + id.version : ''}` : id.service;
  out.product = id.product; out.version = id.version; out.service_verified = true;
  out.confidence = `Identificat din banner (${grab.probe}). Versiunea este cea anunțată de serviciu și poate fi falsificată sau modificată de distribuție.`;
  return out;
}
