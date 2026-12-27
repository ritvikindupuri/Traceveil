import dns from 'node:dns/promises';
import { isPublicIPv4, publicEndpoint } from '@/lib/scan/validation';


export function isPublicResolvedAddress(ip: string): boolean {
  if (ip.includes(':')) {
    const host = ip.toLowerCase();
    if (host === '::1' || host === '::' || host.startsWith('fe80:') || host.startsWith('fc') || host.startsWith('fd')) {
      return false;
    }
    const mapped = host.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
    if (mapped?.[1]) return isPublicIPv4(mapped[1]);
    return true;
  }
  return isPublicIPv4(ip);
}

export async function assertPublicProbeTarget(raw: string): Promise<URL> {
  const url = publicEndpoint(raw.trim());
  const records = await dns.lookup(url.hostname, { all: true });
  if (!records.length) {
    throw new Error('Could not resolve a public address for this endpoint');
  }
  for (const record of records) {
    if (!isPublicResolvedAddress(record.address)) {
      throw new Error('Private, loopback, and link-local destinations are not allowed');
    }
  }
  return url;
}

export async function fetchPublicProbeTarget(url: string | URL, init: RequestInit = {}): Promise<Response> {
  return fetch(url, { ...init, redirect: 'error' });
}
