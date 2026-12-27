import dns from 'node:dns/promises';
import http from 'node:http';
import https from 'node:https';
import { isIP, type LookupFunction } from 'node:net';
import { isPublicIPv4, publicEndpoint } from '@/lib/scan/validation';

function expandIPv6(ip: string): number[] | null {
  const raw = ip.toLowerCase();
  if (isIP(raw) !== 6) return null;

  let head = raw;
  let tail: number[] = [];
  const dotted = raw.match(/^(.*:)(\d+\.\d+\.\d+\.\d+)$/);
  if (dotted?.[1] && dotted[2]) {
    const octets = dotted[2].split('.').map(Number);
    if (octets.length !== 4 || octets.some(n => !Number.isInteger(n) || n < 0 || n > 255)) return null;
    tail = [((octets[0] ?? 0) << 8) | (octets[1] ?? 0), ((octets[2] ?? 0) << 8) | (octets[3] ?? 0)];
    head = dotted[1].slice(0, -1);
  }

  const halves = head.split('::');
  if (halves.length > 2) return null;
  const parse = (part: string) => (part ? part.split(':').map(h => Number.parseInt(h, 16)) : []);
  const left = parse(halves[0] ?? '');
  const right = halves.length === 2 ? parse(halves[1] ?? '') : [];
  if ([...left, ...right, ...tail].some(n => !Number.isInteger(n) || n < 0 || n > 0xffff)) return null;
  const filled = 8 - left.length - right.length - tail.length;
  if (halves.length === 1) {
    if (filled !== 0) return null;
    return [...left, ...tail];
  }
  if (filled < 0) return null;
  return [...left, ...Array(filled).fill(0), ...right, ...tail];
}

export function isPublicResolvedAddress(ip: string): boolean {
  const family = isIP(ip);
  if (family === 4) return isPublicIPv4(ip);
  if (family !== 6) return false;

  const parts = expandIPv6(ip);
  if (!parts || parts.length !== 8) return false;
  const [a, b] = parts;
  if (a === undefined || b === undefined) return false;

  // Allow only IPv6 global unicast (2000::/3), excluding non-public subsets.
  if (a < 0x2000 || a > 0x3fff) return false;
  if (a === 0x2001 && b <= 0x01ff) return false; // Teredo and other IETF protocol assignments
  if (a === 0x2001 && b === 0x0db8) return false; // documentation
  if (a === 0x2002) return false; // 6to4
  return true;
}

export async function resolvePublicProbeAddresses(hostname: string): Promise<string[]> {
  const records = await dns.lookup(hostname, { all: true });
  if (!records.length) {
    throw new Error('Could not resolve a public address for this endpoint');
  }
  const addresses = records.map(record => record.address);
  for (const address of addresses) {
    if (!isPublicResolvedAddress(address)) {
      throw new Error('Private, loopback, and link-local destinations are not allowed');
    }
  }
  return addresses;
}

export async function assertPublicProbeTarget(raw: string): Promise<{ url: URL; addresses: string[] }> {
  const url = publicEndpoint(raw.trim());
  const addresses = await resolvePublicProbeAddresses(url.hostname);
  return { url, addresses };
}

function requestedFamily(options: Parameters<LookupFunction>[1]): number | undefined {
  const family = typeof options === 'number' ? options : options.family;
  if (family === 6 || family === 'IPv6') return 6;
  if (family === 4 || family === 'IPv4') return 4;
  return undefined;
}

export function pinnedLookup(addresses: string[]): LookupFunction {
  return (_hostname, options, callback) => {
    const familyFilter = requestedFamily(options);
    const selected = addresses.find(address => !familyFilter || isIP(address) === familyFilter) ?? addresses[0];
    if (!selected) {
      callback(new Error('No validated address available'), '', 4);
      return;
    }
    const family = isIP(selected) === 6 ? 6 : 4;
    if (typeof options === 'object' && options.all) callback(null, [{ address: selected, family }]);
    else callback(null, selected, family);
  };
}

const MAX_PROBE_RESPONSE_BYTES = 2 * 1024 * 1024;

function headersFromInit(init: RequestInit): Record<string, string> {
  const headers: Record<string, string> = {};
  if (!init.headers) return headers;
  new Headers(init.headers).forEach((value, key) => {
    headers[key] = value;
  });
  return headers;
}

function responseBody(method: string, status: number, chunks: Buffer[]): ArrayBuffer | null {
  if (method === 'HEAD' || status === 204 || status === 205) return null;
  const bytes = Buffer.concat(chunks);
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
}

export async function fetchPublicProbeTarget(raw: string | URL, init: RequestInit = {}, pinnedAddresses?: string[]): Promise<Response> {
  const url = typeof raw === 'string' ? new URL(raw) : raw;
  if (url.protocol !== 'https:' && url.protocol !== 'http:') {
    throw new Error('Only HTTP(S) probe targets are allowed');
  }
  let addresses: string[];
  if (pinnedAddresses?.length) {
    for (const address of pinnedAddresses) {
      if (!isPublicResolvedAddress(address)) {
        throw new Error('Private, loopback, and link-local destinations are not allowed');
      }
    }
    addresses = pinnedAddresses;
  } else if (isIP(url.hostname)) {
    if (!isPublicResolvedAddress(url.hostname)) {
      throw new Error('Private, loopback, and link-local destinations are not allowed');
    }
    addresses = [url.hostname];
  } else {
    addresses = await resolvePublicProbeAddresses(url.hostname);
  }

  const transport = url.protocol === 'https:' ? https : http;
  const method = (init.method || 'GET').toUpperCase();

  return await new Promise<Response>((resolve, reject) => {
    let settled = false;
    const fail = (error: unknown) => {
      if (settled) return;
      settled = true;
      reject(error instanceof Error ? error : new Error('Probe request failed'));
    };

    const req = transport.request({
      protocol: url.protocol,
      hostname: url.hostname,
      port: url.port || (url.protocol === 'https:' ? 443 : 80),
      path: `${url.pathname}${url.search}`,
      method,
      headers: headersFromInit(init),
      lookup: pinnedLookup(addresses),
      servername: url.hostname,
      signal: init.signal ?? undefined,
    }, res => {
      const status = res.statusCode ?? 0;
      let responseEnded = false;
      res.on('error', fail);
      res.on('close', () => {
        if (!responseEnded) fail(new Error('Probe response closed before completion'));
      });
      if (status >= 300 && status < 400) {
        res.resume();
        fail(new Error('Redirects are not allowed'));
        return;
      }
      const chunks: Buffer[] = [];
      let received = 0;
      res.on('data', chunk => {
        if (settled) return;
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        received += buf.length;
        if (received > MAX_PROBE_RESPONSE_BYTES) {
          res.destroy();
          req.destroy();
          fail(new Error('Probe response body exceeded the allowed size'));
          return;
        }
        chunks.push(buf);
      });
      res.on('end', () => {
        responseEnded = true;
        if (settled) return;
        try {
          const headers = new Headers();
          for (const [key, value] of Object.entries(res.headers)) {
            if (typeof value === 'string') headers.set(key, value);
            else if (Array.isArray(value)) headers.set(key, value.join(', '));
          }
          const response = new Response(responseBody(method, status, chunks), {
            status,
            statusText: res.statusMessage || '',
            headers,
          });
          settled = true;
          resolve(response);
        } catch (error) {
          fail(error);
        }
      });
    });
    req.on('error', fail);
    if (typeof init.body === 'string' || init.body instanceof Uint8Array) req.write(init.body);
    req.end();
  });
}
