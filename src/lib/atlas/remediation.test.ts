import { afterEach, describe, expect, it, vi } from 'vitest';
import { Route } from '@/routes/api/remediation-pr';
import { runRemediationAgent } from './remediation.server';

const originalPayload = {
  repoUrl: 'https://github.com/OWNER/REPO',
  patchId: 'patch-1',
  filePath: 'README.md',
  remediatedCode: 'regression-check',
};

async function postRemediation(body: unknown, headers: Record<string, string> = {}) {
  const handler = (Route as unknown as {
    options: { server: { handlers: { POST: (ctx: { request: Request }) => Promise<Response> } } };
  }).options.server.handlers.POST;
  return handler({
    request: new Request('http://traceveil.test/api/remediation-pr', {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...headers },
      body: JSON.stringify(body),
    }),
  });
}

describe('C1 remediation credential scope', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
    vi.unstubAllEnvs();
  });

  it('rejects the original unauthenticated payload with 401 and does not select another user credential', async () => {
    const fetchMock = vi.fn(async () => new Response('{}', { status: 200 }));
    vi.stubGlobal('fetch', fetchMock);
    vi.stubEnv('GITHUB_TOKEN', 'test-server-token-not-real');

    const { supabaseAdmin } = await import('@/integrations/supabase/client.server');
    const fromSpy = vi.spyOn(supabaseAdmin, 'from');

    const response = await postRemediation(originalPayload);
    expect(response.status).toBe(401);
    expect(await response.json()).toEqual({ error: 'Sign in to continue' });
    expect(fetchMock).not.toHaveBeenCalled();
    expect(fromSpy).not.toHaveBeenCalled();
  });

  it('refuses to run the agent without a signed-in user and does not look up stored credentials', async () => {
    const fetchMock = vi.fn(async () => new Response('{}', { status: 200 }));
    vi.stubGlobal('fetch', fetchMock);
    const { supabaseAdmin } = await import('@/integrations/supabase/client.server');
    const fromSpy = vi.spyOn(supabaseAdmin, 'from');

    await expect(runRemediationAgent({
      ...originalPayload,
      title: 'Security Remediation',
      line: 1,
      diff: '',
    })).rejects.toThrow('Sign in to continue');

    expect(fromSpy).not.toHaveBeenCalled();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('does not use another user stored GitHub credential for a signed-in caller', async () => {
    const fetchMock = vi.fn(async () => new Response('{}', { status: 200 }));
    vi.stubGlobal('fetch', fetchMock);
    vi.stubEnv('MCP_TOKEN_ENCRYPTION_SECRET', 'test-only-encryption-key');

    const { encryptToken } = await import('@/lib/scan/token-crypto.server');
    const { githubBinding } = await import('./github-credentials.server');
    const { supabaseAdmin } = await import('@/integrations/supabase/client.server');
    const victimId = 'victim-owner';
    const ciphertext = await encryptToken('test-credential-not-real', githubBinding(victimId));
    await supabaseAdmin.from('github_credentials').upsert({
      user_id: victimId,
      token_ciphertext: ciphertext,
      updated_at: new Date().toISOString(),
    }, { onConflict: 'user_id' });

    try {
      const result = await runRemediationAgent({
        ...originalPayload,
        title: 'Security Remediation',
        line: 1,
        diff: '',
        userId: 'signed-in-owner',
      });
      expect(result.status).toBe('needs_auth');
      expect(fetchMock).not.toHaveBeenCalled();
    } finally {
      await supabaseAdmin.from('github_credentials').delete().eq('user_id', victimId);
    }
  });

  it('opens a pull request with the signed-in caller token and does not merge it', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const headers = new Headers(init?.headers);
      expect(headers.get('Authorization')).toBe('Bearer test-credential-not-real');
      if (url === 'https://api.github.com/repos/OWNER/REPO') {
        return Response.json({ default_branch: 'main' });
      }
      if (url.includes('/git/ref/heads/main')) {
        return Response.json({ object: { sha: 'a'.repeat(40) } });
      }
      if (url.endsWith('/git/refs') && init?.method === 'POST') {
        return Response.json({ ref: 'refs/heads/traceveil/fix' });
      }
      if (url.includes('/contents/README.md') && (!init?.method || init.method === 'GET')) {
        return new Response('missing', { status: 404 });
      }
      if (url.includes('/contents/README.md') && init?.method === 'PUT') {
        return Response.json({ commit: { sha: 'b'.repeat(40) } });
      }
      if (url.endsWith('/pulls') && init?.method === 'POST') {
        return Response.json({ number: 7, html_url: 'https://github.com/OWNER/REPO/pull/7' });
      }
      return new Response(`unexpected ${url}`, { status: 500 });
    });
    vi.stubGlobal('fetch', fetchMock);

    const result = await runRemediationAgent({
      ...originalPayload,
      title: 'Security Remediation',
      line: 1,
      diff: '',
      userId: 'signed-in-owner',
      customToken: 'test-credential-not-real',
    });

    expect(result.isRealPR).toBe(true);
    expect(result.prNumber).toBe(7);
    expect(fetchMock.mock.calls.some(([url]) => String(url).includes('/merge'))).toBe(false);
    expect(result.logs.some(log => log.output.some(line => line.includes('left open for manual review')))).toBe(true);
  });
});
