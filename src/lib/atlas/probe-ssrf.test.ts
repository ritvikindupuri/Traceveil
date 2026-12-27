import { afterEach, describe, expect, it, vi } from 'vitest';

const lookupMock = vi.fn();
vi.mock('node:dns/promises', () => ({
  default: {
    lookup: (...args: unknown[]) => lookupMock(...args),
  },
  lookup: (...args: unknown[]) => lookupMock(...args),
}));

import { executeLiveProbeRequest } from './probe.functions';
import { checkLiveEndpointDriftRequest } from './defense.functions';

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
    const { assertPublicProbeTarget } = await import('./public-probe-target');

    await expect(assertPublicProbeTarget('http://127.0.0.1/')).rejects.toThrow();
    await expect(assertPublicProbeTarget('https://169.254.169.254/')).rejects.toThrow();
    await expect(assertPublicProbeTarget('https://[::1]/')).rejects.toThrow();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('rejects a public hostname that resolves to a private address before fetch', async () => {
    const fetchMock = vi.fn(async () => new Response('secret', { status: 200 }));
    vi.stubGlobal('fetch', fetchMock);
    lookupMock.mockResolvedValue([{ address: '127.0.0.1', family: 4 }]);

    const { assertPublicProbeTarget } = await import('./public-probe-target');
    await expect(assertPublicProbeTarget('https://public.example.net/')).rejects.toThrow('Private, loopback, and link-local destinations are not allowed');
    expect(fetchMock).not.toHaveBeenCalled();
  });
});
