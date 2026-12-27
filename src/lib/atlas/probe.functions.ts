import { createServerFn } from '@tanstack/react-start';
import { requireSupabaseAuth } from '@/integrations/supabase/auth-middleware';
import type { LiveProbeInput, LiveProbeResult } from './probe.server';

export type { LiveProbeInput, LiveProbeResult };

export const executeLiveProbe = createServerFn({ method: 'POST' })
  .middleware([requireSupabaseAuth])
  .validator((data: unknown) => data as LiveProbeInput)
  .handler(async ({ data }): Promise<LiveProbeResult> => {
    const { executeLiveProbeRequest } = await import('./probe.server');
    const { getRequest } = await import('@tanstack/react-start/server');
    return executeLiveProbeRequest(getRequest(), data);
  });
