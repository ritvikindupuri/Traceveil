import { createServerFn } from '@tanstack/react-start';
import { requireSupabaseAuth } from '@/integrations/supabase/auth-middleware';
import { runRemediationAgent, type RemediationInput } from './remediation.server';

export type LiveRemediationLog = {
  command?: string;
  output: string[];
  type?: 'cmd' | 'info' | 'success' | 'warn' | 'error';
};

export type LiveRemediationResult = {
  ok: boolean;
  isRealPR: boolean;
  prNumber?: number;
  prUrl: string;
  branchName: string;
  commitSha: string;
  logs: LiveRemediationLog[];
  status: 'completed' | 'failed' | 'needs_auth';
  error?: string;
};

export const executeLiveRemediationPR = createServerFn({ method: 'POST' })
  .middleware([requireSupabaseAuth])
  .validator((input: RemediationInput) => input)
  .handler(async ({ data, context }): Promise<LiveRemediationResult> => {
    const { userId: _clientUserId, ...rest } = data;
    return runRemediationAgent({ ...rest, userId: context.userId });
  });
