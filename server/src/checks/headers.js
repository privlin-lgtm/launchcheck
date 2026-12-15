import { lookup } from 'node:dns';
import https from 'node:https';
import { BlockList, isIP } from 'node:net';

// Check 2: security headers. Fetch the app's live URL once (read-only GET), read the
// response headers, and turn each missing or weak header into a finding.
// Only the headers are read; the page body is never downloaded or stored.

// The check makes our server fetch a URL a user typed in. Without a guard, that URL could
// point at our own network (Render internals, cloud metadata at 169.254.169.254, localhost):
// a server-side request forgery (SSRF). So every address the host name resolves to is
// checked against these private and reserved ranges, at connect time, on every redirect too.
const PRIVATE = new BlockList();
for (const [net, prefix] of [
  ['0.0.0.0', 8], // "this network"
  ['10.0.0.0', 8], // private
  ['100.64.0.0', 10], // carrier-grade NAT
  ['127.0.0.0', 8], // loopback
  ['169.254.0.0', 16], // link-local, cloud metadata
  ['172.16.0.0', 12], // private
  ['192.0.0.0', 24], // IETF protocol assignments
  ['192.168.0.0', 16], // private
  ['198.18.0.0', 15], // benchmarking
  ['224.0.0.0', 4], // multicast
  ['240.0.0.0', 4], // reserved, broadcast
]) {
  PRIVATE.addSubnet(net, prefix, 'ipv4');
}
for (const [net, prefix] of [
  ['::', 128], // unspecified
  ['::1', 128], // loopback
  ['::', 96], // IPv4-compatible (::127.0.0.1), deprecated
  ['::ffff:0:0:0', 96], // SIIT-translated IPv4
  ['64:ff9b::', 96], // NAT64, can map to private IPv4
  ['64:ff9b:1::', 48], // local-use NAT64
  ['2001::', 32], // Teredo tunnels
  ['2002::', 16], // 6to4 tunnels, embed any IPv4
  ['fc00::', 7], // unique local (private)
  ['fe80::', 10], // link-local
  ['ff00::', 8], // multicast
]) {
  PRIVATE.addSubnet(net, prefix, 'ipv6');
}

// True if the address is private or reserved. BlockList also matches IPv4-mapped
// IPv6 addresses (::ffff:127.0.0.1) against the IPv4 ranges.
export function isPrivateAddress(address) {
  return PRIVATE.check(address, isIP(address) === 6 ? 'ipv6' : 'ipv4');
}

// A DNS lookup that refuses private addresses. https.request calls it right before it
// connects, so the address checked is the address used: a host name cannot pass the
// check and then resolve somewhere else (DNS rebinding).
function safeLookup(hostname, options, callback) {
  lookup(hostname, { ...options, all: true }, (err, addresses) => {
    if (err) return callback(err);
    if (addresses.some((a) => isPrivateAddress(a.address))) {
      const blocked = new Error(`${hostname} points to a private network address`);
      blocked.code = 'PRIVATE_ADDRESS';
      return callback(blocked);
    }
    if (options.all) return callback(null, addresses);
    callback(null, addresses[0].address, addresses[0].family);
  });
}

// Same rules as cleanLiveUrl in routes/apps.js, checked again on every redirect target:
// https only, default port, no credentials, and no raw private IP (a raw IP skips DNS,
// so safeLookup would never see it).
function assertSafeUrl(url) {
  if (url.protocol !== 'https:') throw scanError(`it sends visitors to a non-https address (${url.protocol})`);
  if (url.port || url.username || url.password) throw scanError('it sends visitors to a custom port or a URL with a password');
  const host = url.hostname.replace(/^\[|\]$/g, '');
  if (isIP(host) && isPrivateAddress(host)) throw scanError('it points to a private network address');
  // Same "needs a dot" rule as cleanLiveUrl, so a redirect to a one-word internal name
  // (a private service on our host) is refused before DNS, and the error cannot reveal
  // whether that name exists.
  if (!isIP(host) && !host.includes('.')) throw scanError('it sends visitors to an address without a domain name');
}

// An error whose message is safe to show the user as the scan's failure reason.
// Also used by the secrets check (checks/secrets.js).
export function scanError(reason) {
  const err = new Error(reason);
  err.userMessage = reason;
  return err;
}

const MAX_REDIRECTS = 3;
// The whole check, redirects included, must finish within this time.
const TOTAL_TIMEOUT_MS = 15_000;

// One GET; resolves with the status and headers as soon as they arrive.
function getOnce(url, signal) {
  return new Promise((resolve, reject) => {
    const req = https.request(
      url,
      {
        method: 'GET',
        lookup: safeLookup,
        // A fresh connection each time: a pooled socket would skip safeLookup.
        agent: false,
        signal,
        headers: { 'user-agent': 'LaunchCheck security headers check (read-only)', accept: 'text/html,*/*' },
      },
      (res) => {
        // Headers are all we need; drop the connection instead of downloading the body.
        res.destroy();
        resolve({ status: res.statusCode, headers: res.headers });
      },
    );
    req.on('error', reject);
    // Node drops a "101 Switching Protocols" answer with no response and no error, and then the
    // timeout has nothing left to stop. 'close' always comes, and after an answer it changes nothing.
    req.on('close', () => reject(scanError('it did not answer with a web page')));
    req.end();
  });
}

// Fetch the live URL's response headers, following up to MAX_REDIRECTS redirects
// (apex to www, for example) and checking each new address first.
// Returns { url, status, headers } for the final page. Headers have lowercase names.
export async function fetchHeaders(liveUrl) {
  const signal = AbortSignal.timeout(TOTAL_TIMEOUT_MS);
  let url = new URL(liveUrl);
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    assertSafeUrl(url);
    const res = await getOnce(url, signal);
    if (res.status >= 300 && res.status < 400 && res.headers.location) {
      url = new URL(res.headers.location, url);
      continue;
    }
    // An error page (404, a WAF's 403 challenge, a 503) is not the app; grading its headers
    // would give a wrong report, so the scan fails with the status instead.
    if (res.status >= 400) throw scanError(`it answered HTTP ${res.status} instead of the app's page`);
    return { url: url.href, status: res.status, headers: res.headers };
  }
  throw scanError(`it redirected more than ${MAX_REDIRECTS} times`);
}

// The failure reason stored on the scan and shown to the user. Known causes get a
// plain sentence; anything else keeps its error code, so a failure is never a bare "try again".
export function scanFailureReason(err, liveUrl) {
  const host = new URL(liveUrl).hostname;
  const why =
    err.userMessage ??
    {
      PRIVATE_ADDRESS: 'it points to a private network address',
      ENOTFOUND: `${host} was not found in DNS`,
      ECONNREFUSED: 'the server refused the connection',
      ECONNRESET: 'the server closed the connection',
      ABORT_ERR: `it did not answer within ${TOTAL_TIMEOUT_MS / 1000} seconds`,
      CERT_HAS_EXPIRED: 'its HTTPS certificate has expired',
      ERR_TLS_CERT_ALTNAME_INVALID: 'its HTTPS certificate is for a different domain',
    }[err.code] ??
    (err.name === 'TimeoutError' ? `it did not answer within ${TOTAL_TIMEOUT_MS / 1000} seconds` : null) ??
    `the request failed (${err.code ?? err.name ?? 'unknown error'})`;
  return `Could not check ${host}: ${why}.`;
}

// 180 days: the minimum HSTS max-age that browsers' preload lists accept is one year,
// and common scanners treat under six months as weak.
const HSTS_MIN_SECONDS = 180 * 24 * 60 * 60;

// Turn response headers into findings. Pure function, so it is tested without a network.
// Severities were reviewed in card 6 and kept: a missing header weakens the site's defences
// but opens no data by itself, so none is critical. Points per severity are in score.js.
export function headerFindings(headers) {
  const findings = [];
  const add = (severity, title, header, value) =>
    findings.push({ check_type: 'headers', severity, title, details: { header, value: value ?? null } });

  const csp = headers['content-security-policy'];
  if (!csp) {
    add('high', 'No Content-Security-Policy: an XSS bug can load and run any script', 'content-security-policy');
  }

  const hsts = headers['strict-transport-security'];
  if (!hsts) {
    add('medium', 'No Strict-Transport-Security: browsers may still try plain http first', 'strict-transport-security');
  } else {
    // RFC 6797 allows the value in quotes: max-age="31536000".
    const maxAge = Number(/max-age="?(\d+)/i.exec(hsts)?.[1] ?? 0);
    if (maxAge < HSTS_MIN_SECONDS) {
      add('low', 'Strict-Transport-Security max-age is under 180 days', 'strict-transport-security', hsts);
    }
  }

  const nosniff = headers['x-content-type-options'];
  // Node joins a header sent twice with ", " ("nosniff, nosniff"); browsers use the first value.
  if (nosniff?.split(',')[0].trim().toLowerCase() !== 'nosniff') {
    add('medium', 'X-Content-Type-Options is not "nosniff": browsers may guess file types', 'x-content-type-options', nosniff);
  }

  // Either header stops other sites from showing this page in a frame (clickjacking).
  if (!headers['x-frame-options'] && !/frame-ancestors/i.test(csp ?? '')) {
    add('medium', 'No X-Frame-Options or CSP frame-ancestors: other sites can frame this page', 'x-frame-options');
  }

  if (!headers['referrer-policy']) {
    add('low', 'No Referrer-Policy: full URLs may leak to other sites', 'referrer-policy');
  }

  if (!headers['permissions-policy']) {
    add('low', 'No Permissions-Policy: camera, microphone and location are not locked down', 'permissions-policy');
  }

  const poweredBy = headers['x-powered-by'];
  if (poweredBy) {
    add('low', 'X-Powered-By reveals the server software', 'x-powered-by', poweredBy);
  }

  return findings;
}
