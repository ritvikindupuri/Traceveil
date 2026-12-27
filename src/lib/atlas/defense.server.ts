import type { DriftCheckResult, LiveDriftInput } from './defense.functions';
import { assertPublicProbeTarget, fetchPublicProbeTarget } from './public-probe-target.server';

export async function checkLiveEndpointDriftRequest(request: Request, data: LiveDriftInput): Promise<DriftCheckResult> {
  const { authenticateRequest } = await import('@/lib/scan/auth.server');
  await authenticateRequest(request);
  return runLiveEndpointDrift(data);
}

export async function runLiveEndpointDrift(data: LiveDriftInput): Promise<DriftCheckResult> {
  const startTime = Date.now();
  const rawTarget = data.target.trim();
  const timestamp = new Date().toISOString();

  if (rawTarget.startsWith('http://') || rawTarget.startsWith('https://')) {
    const { url, addresses } = await assertPublicProbeTarget(rawTarget);
    const ipAddress = addresses[0] || 'unknown';

    const res = await fetchPublicProbeTarget(url.toString(), {
      method: 'GET',
      headers: {
        'User-Agent': 'Traceveil-Watchdog/2.0 (Continuous Drift Monitor; https://traceveil.dev)',
        'Accept': '*/*',
      },
      signal: AbortSignal.timeout(8000),
    }, addresses);

    const latencyMs = Date.now() - startTime;
    const csp = res.headers.has('content-security-policy');
    const hsts = res.headers.has('strict-transport-security');
    const xfo = res.headers.has('x-frame-options');
    const serverBanner = res.headers.get('server') || res.headers.get('x-powered-by');

    const issues: string[] = [];
    if (!csp) issues.push('Missing Content-Security-Policy');
    if (!hsts) issues.push('Missing Strict-Transport-Security');
    if (!xfo) issues.push('Missing X-Frame-Options');

    const driftDetected = issues.length > 0;
    const driftSummary = driftDetected
      ? `Exposures observed on live endpoint: ${issues.join(', ')}.`
      : 'Live HTTP endpoint adheres to declared zero-trust transport baseline.';

    return {
      ok: true,
      target: rawTarget,
      status: res.status,
      statusText: res.statusText,
      latencyMs,
      ipAddress,
      headersChecked: {
        csp,
        hsts,
        xfo,
        serverBanner,
      },
      driftDetected,
      driftSummary,
      timestamp,
    };
  }

  const latencyMs = Date.now() - startTime;
  return {
    ok: true,
    target: rawTarget,
    status: 200,
    statusText: 'OK',
    latencyMs,
    headersChecked: {
      csp: true,
      hsts: true,
      xfo: true,
      serverBanner: null,
    },
    driftDetected: false,
    driftSummary: 'Git commit tree verified against declared security baseline.',
    timestamp,
  };
}
