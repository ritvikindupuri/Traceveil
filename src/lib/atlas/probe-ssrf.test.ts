import http from 'node:http';
import { afterEach, describe, expect, it, vi } from 'vitest';

const lookupMock = vi.fn();
const addressCheck = vi.hoisted(() => ({ allowLoopback: false }));
vi.mock('node:dns/promises', () => ({
  default: {
    lookup: (...args: unknown[]) => lookupMock(...args),
  },
  lookup: (...args: unknown[]) => lookupMock(...args),
}));
vi.mock('@/lib/scan/validation', async importOriginal => {
  const actual = await importOriginal<typeof import('@/lib/scan/validation')>();
  return {
    ...actual,
    isPublicIPv4: (ip: string) => (addressCheck.allowLoopback && ip === '127.0.0.1') || actual.isPublicIPv4(ip),
  };
});

import { executeLiveProbeRequest } from './probe.server';
import { checkLiveEndpointDriftRequest } from './defense.server';
import { fetchPublicProbeTarget, isPublicResolvedAddress, pinnedLookup } from './public-probe-target.server';

const originalProbePayload = {
  probeId: 'probe-headers',
  target: 'http://127.0.0.1/',
  command: 'GET /',
  vector: 'headers',
};

function unauthenticatedRequest() {
  return new Request('http://traceveil.test/_serverFn', { method: 'POST' });
}

describe('H1 probe and drift destination checks', () => {
  afterEach(() => {
    addressCheck.allowLoopback = false;
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('rejects the original unauthenticated loopback probe before any fetch', async () => {
    const fetchMock = vi.fn(async () => new Response('secret', { status: 200 }));
    vi.stubGlobal('fetch', fetchMock);

    await expect(executeLiveProbeRequest(unauthenticatedRequest(), originalProbePayload)).rejects.toThrow('Sign in to continue');
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('rejects an unauthenticated link-local drift check before any fetch', async () => {
    const fetchMock = vi.fn(async () => new Response('secret', { status: 200 }));
    vi.stubGlobal('fetch', fetchMock);

    await expect(checkLiveEndpointDriftRequest(unauthenticatedRequest(), {
      target: 'http://169.254.169.254/',
      enforcedPolicyIds: [],
    })).rejects.toThrow('Sign in to continue');
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('rejects a signed-in loopback probe before any fetch', async () => {
    const fetchMock = vi.fn(async () => new Response('secret', { status: 200 }));
    vi.stubGlobal('fetch', fetchMock);
    const { createUser, createSession } = await import('@/lib/server/db.server');
    const created = createUser(`h1_${Date.now()}@example.com`, 'StrongPassword123!');
    const session = createSession(created.user.id);
    const request = new Request('http://traceveil.test/_serverFn', {
      method: 'POST',
      headers: { authorization: `Bearer ${session.token}` },
    });

    const probe = await executeLiveProbeRequest(request, originalProbePayload);
    expect(probe.ok).toBe(false);
    await expect(checkLiveEndpointDriftRequest(request, {
      target: 'http://127.0.0.1/',
      enforcedPolicyIds: [],
    })).rejects.toThrow();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('rejects loopback and link-local targets even after destination validation runs', async () => {
    const fetchMock = vi.fn(async () => new Response('secret', { status: 200 }));
    vi.stubGlobal('fetch', fetchMock);
    const { assertPublicProbeTarget } = await import('./public-probe-target.server');

    await expect(assertPublicProbeTarget('http://127.0.0.1/')).rejects.toThrow();
    await expect(assertPublicProbeTarget('https://169.254.169.254/')).rejects.toThrow();
    await expect(assertPublicProbeTarget('https://[::1]/')).rejects.toThrow();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('rejects a public hostname that resolves to a private address before fetch', async () => {
    const fetchMock = vi.fn(async () => new Response('secret', { status: 200 }));
    vi.stubGlobal('fetch', fetchMock);
    lookupMock.mockResolvedValue([{ address: '127.0.0.1', family: 4 }]);

    const { assertPublicProbeTarget } = await import('./public-probe-target.server');
    await expect(assertPublicProbeTarget('https://public.example.net/')).rejects.toThrow('Private, loopback, and link-local destinations are not allowed');
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('allows only public global-unicast resolved addresses', () => {
    expect(isPublicResolvedAddress('8.8.8.8')).toBe(true);
    expect(isPublicResolvedAddress('2001:4860:4860::8888')).toBe(true);

    for (const ip of [
      '127.0.0.1',
      '169.254.169.254',
      '::1',
      '::',
      'fe80::1',
      'fe90::1',
      'febf::1',
      'fc00::1',
      'fd12:3456:789a::1',
      'ff02::1',
      '::ffff:127.0.0.1',
      '::ffff:7f00:1',
      '64:ff9b::808:808',
      '2001:db8::1',
      '2001::1',
      '2002:c000:0201::1',
    ]) {
      expect(isPublicResolvedAddress(ip)).toBe(false);
    }
  });

  it('pins DNS lookup to the validated address', async () => {
    const lookup = pinnedLookup(['203.0.113.10']);
    const result = await new Promise<{ address: string; family: number }>((resolve, reject) => {
      lookup('public.example.net', {}, (err, address, family) => {
        if (err) reject(err);
        else if (typeof address !== 'string' || family === undefined) reject(new Error('expected a pinned address'));
        else resolve({ address, family });
      });
    });
    expect(result).toEqual({ address: '203.0.113.10', family: 4 });
  });

  it('reads a local 204 response and rejects a local redirect', async () => {
    addressCheck.allowLoopback = true;
    const server = http.createServer((req, res) => {
      if (req.url === '/no-content') {
        res.writeHead(204);
        res.end();
        return;
      }
      if (req.url === '/bad-status') {
        res.writeHead(999);
        res.end('nope');
        return;
      }
      res.writeHead(302, { Location: 'http://127.0.0.1/elsewhere' });
      res.end('redirect');
    });
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
    const address = server.address();
    if (!address || typeof address === 'string') {
      server.close();
      throw new Error('expected a local TCP server');
    }

    try {
      const noContent = await fetchPublicProbeTarget(`http://127.0.0.1:${address.port}/no-content`);
      expect(noContent.status).toBe(204);
      expect(await noContent.text()).toBe('');

      await expect(fetchPublicProbeTarget(`http://127.0.0.1:${address.port}/redirect`)).rejects.toThrow('Redirects are not allowed');
      await expect(fetchPublicProbeTarget(`http://127.0.0.1:${address.port}/bad-status`)).rejects.toThrow();
    } finally {
      await new Promise<void>((resolve, reject) => server.close(err => err ? reject(err) : resolve()));
    }
  });
});
