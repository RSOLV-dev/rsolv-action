import { describe, expect, test } from 'vitest';
import { readFileSync } from 'fs';
import { resolve } from 'path';
import { FAILSAFE_SCHEMA, load } from 'js-yaml';

// RFC-151 §5 / VBF 11.1: publish files the issue (a signed PR, or a signed refusal labelling it
// rsolv:unconfirmed) on verify's verified or rejected, or on work's not_validated, and never
// after a job that failed, crashed or was cancelled.
const workflow = load(
  readFileSync(resolve(__dirname, '../../../.github/workflows/rsolv-issue.yml'), 'utf8'),
  { schema: FAILSAFE_SCHEMA }
) as { jobs: { publish: { if: string; needs: string[] | string } } };

const condition = workflow.jobs.publish.if;

type Result = 'success' | 'failure' | 'cancelled' | 'skipped';
interface Job { result: Result; outputs: { outcome?: string } }
interface Run { work: Job; verify: Job; cancelled?: boolean }

// The publish condition uses only this subset of GitHub's expression syntax: needs.<job>.result,
// needs.<job>.outputs.outcome, single-quoted strings, ==, &&, ||, !, parentheses and
// cancelled(). JavaScript evaluates that subset as GitHub does; GitHub's == also ignores case,
// which only matters for outcomes the host never writes. Anything outside it fails here first.
const SUBSET = /^(?:\s|\(|\)|&&|\|\||!(?!=)|==|'[a-z_]+'|cancelled\(\)|needs\.(?:work|verify)\.(?:result|outputs\.outcome))+$/;

const runs = (run: Run): boolean => {
  const evaluate = new Function('needs', 'cancelled', `return (${condition});`) as (
    needs: Record<string, { result: Result; outputs: Record<string, string> }>,
    cancelled: () => boolean
  ) => boolean;
  // An unset output is '' to GitHub.
  const job = ({ result, outputs }: Job) => ({ result, outputs: { outcome: outputs.outcome ?? '' } });
  return evaluate({ work: job(run.work), verify: job(run.verify) }, () => run.cancelled === true) === true;
};

const work = (result: Result, outcome?: string): Job => ({ result, outputs: { outcome } });
const verify = work;
const skipped = verify('skipped');

describe('the publish job in rsolv-issue.yml', () => {
  test('uses only the expression subset this test can evaluate', () => {
    expect(condition).toMatch(SUBSET);
  });

  // A status function in if: stops GitHub adding its implicit success(), which would skip
  // publish whenever verify was skipped; the job-result checks above it stand in for it.
  test('carries its own status check, so a skipped verify does not skip publish', () => {
    expect(condition).toContain('!cancelled()');
  });

  test('needs both work and verify, so it can read work\'s outcome when verify was skipped', () => {
    expect(workflow.jobs.publish.needs).toEqual(['work', 'verify']);
  });

  describe('runs', () => {
    test.each<[string, Run]>([
      ['when verify proved the fix (a pull request)', { work: work('success', 'mitigated'), verify: verify('success', 'verified') }],
      ['when verify refused the issue (a refusal: not eligible)', { work: work('success', 'mitigated'), verify: verify('success', 'rejected') }],
      ['when VALIDATE ended without proof (a refusal: not validated)', { work: work('success', 'not_validated'), verify: skipped }]
    ])('%s', (_name, run) => {
      expect(runs(run)).toBe(true);
    });
  });

  describe('never runs', () => {
    test.each<[string, Run]>([
      ['when verify judged the fix failed (a verdict, not a refusal)', { work: work('success', 'mitigated'), verify: verify('success', 'verify_failed') }],
      ['when work found a false positive', { work: work('success', 'false_positive'), verify: skipped }],
      ['when work could not produce a fix', { work: work('success', 'mitigation_failed'), verify: skipped }],
      ['when work validated without mitigating', { work: work('success', 'validated'), verify: skipped }],
      ['when the work job failed', { work: work('failure'), verify: skipped }],
      ['when the work job crashed after writing not_validated', { work: work('failure', 'not_validated'), verify: skipped }],
      ['when the work job was cancelled', { work: work('cancelled', 'not_validated'), verify: skipped }],
      ['when the verify job failed', { work: work('success', 'mitigated'), verify: verify('failure') }],
      ['when the verify job crashed after writing rejected', { work: work('success', 'mitigated'), verify: verify('failure', 'rejected') }],
      ['when the verify job crashed after writing verified', { work: work('success', 'mitigated'), verify: verify('failure', 'verified') }],
      ['when the verify job was cancelled', { work: work('success', 'mitigated'), verify: verify('cancelled', 'verified') }],
      ['when the run was cancelled', { work: work('success', 'mitigated'), verify: verify('success', 'verified'), cancelled: true }],
      ['when verify was skipped after a mitigated work', { work: work('success', 'mitigated'), verify: skipped }],
      ['on a skipped verify\'s rejected after a mitigated work', { work: work('success', 'mitigated'), verify: verify('skipped', 'rejected') }]
    ])('%s', (_name, run) => {
      expect(runs(run)).toBe(false);
    });
  });
});
