import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, symlinkSync, writeFileSync } from 'node:fs';
import { gunzipSync } from 'node:zlib';
import { OneQueueClient } from '../src/lib/client.ts';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { run, type RunDeps } from '../src/run.ts';
import { assertNoLeak, FAKE_TOKEN, fakeRunner, fixtureText, makeHostile, PLAIN_SECRET, type RecordedCall } from './helpers.ts';
import { SCENARIOS, startMockServer, type MockConfig, type MockServer } from './mock-server.ts';

// Built at runtime so secret scanners do not flag this public repository.
const KEY = ['oq', 'live', 'supersecretkey', '0123456789'].join('_');
const SHA = 'a'.repeat(40);

let server: MockServer | undefined;
let dir: string;
let lines: string[];

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'oq-test-'));
  lines = [];
});
afterEach(async () => {
  await server?.close();
  server = undefined;
});

const ws = () => join(dir, 'ws');
const cleanGitleaks = () => JSON.stringify({ version: '2.1.0', runs: [{ tool: { driver: { name: 'gitleaks', rules: [] } }, results: [] }] });

function baseEnv(inputs: Record<string, string>, extra: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv {
  const event = join(dir, 'event.json');
  writeFileSync(event, JSON.stringify({ repository: { default_branch: 'main' }, pull_request: { number: 42, head: { sha: 'b'.repeat(40), ref: 'feat' }, base: { ref: 'main' } } }));
  writeFileSync(join(dir, 'summary.md'), '');
  writeFileSync(join(dir, 'output.txt'), '');
  const env: NodeJS.ProcessEnv = {
    GITHUB_WORKSPACE: ws(),
    GITHUB_REPOSITORY: 'acme/app',
    GITHUB_SHA: SHA,
    GITHUB_REF: 'refs/pull/42/merge',
    GITHUB_EVENT_NAME: 'pull_request',
    GITHUB_EVENT_PATH: event,
    GITHUB_RUN_ID: '987',
    GITHUB_RUN_ATTEMPT: '1',
    GITHUB_SERVER_URL: 'https://github.com',
    GITHUB_STEP_SUMMARY: join(dir, 'summary.md'),
    GITHUB_OUTPUT: join(dir, 'output.txt'),
    RUNNER_TEMP: dir,
    ONEQUEUE_ACTION_VERSION: '1.0.0-test',
    ONEQUEUE_TRIVY_VERSION: '0.76.1',
    AWS_SECRET_ACCESS_KEY: PLAIN_SECRET, // must never be uploaded
    ...extra,
  };
  for (const [k, v] of Object.entries(inputs)) env[`INPUT_${k.toUpperCase()}`] = v;
  return env;
}

interface Opts {
  scenario?: MockConfig;
  inputs?: Record<string, string>;
  scans?: Partial<Record<string, string>>;
  calls?: RecordedCall[];
}

async function go(o: Opts = {}): Promise<number> {
  server = await startMockServer({ ...(o.scenario ?? SCENARIOS.accepted), apiKey: KEY });
  let t = 0;
  const deps: RunDeps = {
    env: baseEnv({ 'api-key': KEY, 'api-url': server.url, ...o.inputs }),
    write: (l) => lines.push(l),
    runCommand: fakeRunner(
      o.scans ?? { trivy: fixtureText('trivy', ws()), semgrep: fixtureText('semgrep', ws()), gitleaks: cleanGitleaks() },
      o.calls,
    ),
    sleep: async (ms) => {
      t += ms;
    },
    now: () => t,
    backoffMs: 1,
  };
  return run(deps);
}

const out = () => lines.join('\n');
const summary = () => readFileSync(join(dir, 'summary.md'), 'utf8');
const outputs = () => readFileSync(join(dir, 'output.txt'), 'utf8');
const uploads = () => server!.requests.filter((r) => r.method === 'POST');

describe('upload mode', () => {
  it('uploads redacted findings with metadata and exits 0', async () => {
    expect(await go()).toBe(0);
    expect(uploads()).toHaveLength(1);
    const body = uploads()[0]!.json;
    expect(body.schemaVersion).toBe(1);
    expect(body.mode).toBe('upload');
    expect(body.failOn).toBe('critical');
    expect(body.metadata).toEqual({
      repository: 'acme/app',
      sha: SHA,
      ref: 'refs/pull/42/merge',
      eventName: 'pull_request',
      defaultBranch: 'main',
      branch: 'feat',
      baseRef: 'main',
      pullRequest: { number: 42, headSha: 'b'.repeat(40), headRef: 'feat', baseRef: 'main' },
      runId: '987',
      runAttempt: '1',
      runUrl: 'https://github.com/acme/app/actions/runs/987',
      actionVersion: '1.0.0-test',
      scanners: {
        trivy: { status: 'ok', findings: 2, version: '0.76.1' },
        semgrep: { status: 'ok', findings: 1, version: '1.182.1' },
        gitleaks: { status: 'ok', findings: 0 },
      },
      coverage: [],
    });
    expect(body.sarif.version).toBe('2.1.0');
    expect(body.sarif.runs).toHaveLength(3);
    // No server polling in upload mode
    expect(server!.requests.filter((r) => r.method === 'GET')).toHaveLength(0);
    expect(summary()).toContain('upl_test123');
    expect(summary()).toContain('**Findings uploaded:** 3');
    expect(outputs()).toContain('upload-id=upl_test123');
  });

  it('sends the envelope as raw gzip bytes with Content-Type application/gzip', async () => {
    expect(await go()).toBe(0);
    const req = uploads()[0]!;
    expect(req.headers['content-type']).toBe('application/gzip');
    expect(req.headers['content-encoding']).toBeUndefined();
    expect([...req.raw.subarray(0, 2)]).toEqual([0x1f, 0x8b]);
    expect(req.headers.authorization).toBe(`Bearer ${KEY}`);
    expect(req.headers['idempotency-key']).toMatch(/^[0-9a-f-]{36}$/);
  });

  it('uses one Idempotency-Key per run, reused on every retry', async () => {
    expect(await go({ scenario: SCENARIOS.error500 })).toBe(0);
    expect(uploads()).toHaveLength(4);
    expect(new Set(uploads().map((r) => r.headers['idempotency-key'])).size).toBe(1);
  });

  it('never sends planted secrets, environment variables or source code', async () => {
    const hostile = (t: 'trivy' | 'semgrep' | 'gitleaks') => JSON.stringify(makeHostile(JSON.parse(fixtureText(t, ws())), PLAIN_SECRET));
    expect(await go({ scans: { trivy: hostile('trivy'), semgrep: hostile('semgrep'), gitleaks: hostile('gitleaks') } })).toBe(0);
    expect(uploads()).toHaveLength(1);
    assertNoLeak(uploads()[0]!.body, [FAKE_TOKEN, PLAIN_SECRET, KEY]);
  });

  it('never fails the build when the upload returns 500 (after retries)', async () => {
    expect(await go({ scenario: SCENARIOS.error500 })).toBe(0);
    expect(uploads()).toHaveLength(4);
    expect(out()).toMatch(/::warning::OneQueue upload failed: HTTP 500/);
  });

  it('never fails the build when the API is unreachable', async () => {
    server = await startMockServer(SCENARIOS.accepted);
    const url = server.url;
    await server.close();
    server = undefined;
    const code = await run({
      env: baseEnv({ 'api-key': KEY, 'api-url': url }),
      write: (l) => lines.push(l),
      runCommand: fakeRunner({ trivy: fixtureText('trivy', ws()), semgrep: 'crash', gitleaks: cleanGitleaks() }),
      sleep: async () => {},
      backoffMs: 1,
    });
    expect(code).toBe(0);
    expect(out()).toMatch(/OneQueue upload failed: network error/);
  });

  it('warns but passes when Gitleaks finds secrets', async () => {
    const code = await go({ scans: { trivy: 'nosarif', semgrep: 'nosarif', gitleaks: fixtureText('gitleaks', ws()) } });
    expect(code).toBe(0);
    expect(out()).toMatch(/::warning::Gitleaks found 2 secret\(s\)/);
  });

  it('continues when a scanner crashes and reports it', async () => {
    const code = await go({ scans: { trivy: 'crash', semgrep: fixtureText('semgrep', ws()), gitleaks: 'badjson' } });
    expect(code).toBe(0);
    expect(out()).toMatch(/::warning::trivy failed \(exited with code 2\)\. Continuing/);
    expect(out()).toMatch(/::warning::gitleaks failed \(no valid SARIF output/);
    const body = uploads()[0]!.json;
    expect(body.metadata.scanners.trivy.status).toBe('failed');
    expect(body.metadata.scanners.semgrep.status).toBe('ok');
    expect(body.sarif.runs).toHaveLength(1);
  });

  it('neutralises workflow commands in scanner stderr', async () => {
    await go({ scans: { trivy: 'crash', semgrep: 'nosarif', gitleaks: 'nosarif' } });
    const i = lines.findIndex((l) => l.startsWith('::stop-commands::'));
    const j = lines.findIndex((l) => l.includes('::set-output'));
    const token = lines[i]!.split('::')[2];
    const k = lines.indexOf(`::${token}::`);
    expect(i).toBeGreaterThan(-1);
    expect(j).toBeGreaterThan(i);
    expect(k).toBeGreaterThan(j);
  });

  it('exits 0 even if every scanner fails to start', async () => {
    expect(await go({ scans: {} })).toBe(0);
  });

  it('runs only the enabled scanners', async () => {
    const calls: RecordedCall[] = [];
    await go({ inputs: { scanners: 'semgrep, gitleaks' }, calls });
    expect(calls.map((c) => c.cmd)).toEqual(['semgrep', 'gitleaks']);
  });

  it('passes semgrep-config, metrics off, and gitleaks dir mode by default', async () => {
    const calls: RecordedCall[] = [];
    await go({ inputs: { 'semgrep-config': 'p/owasp-top-ten, .semgrep/rules.yml' }, calls });
    const sg = calls.find((c) => c.cmd === 'semgrep')!;
    expect(sg.args).toEqual(expect.arrayContaining(['--config', 'p/owasp-top-ten', '.semgrep/rules.yml', '--metrics=off']));
    expect(sg.env.SEMGREP_SEND_METRICS).toBe('off');
    const gl = calls.find((c) => c.cmd === 'gitleaks')!;
    expect(gl.args[0]).toBe('dir');
    const tv = calls.find((c) => c.cmd === 'trivy')!;
    expect(tv.args).toEqual(expect.arrayContaining(['--scanners', 'vuln,misconfig']));
  });

  it('uses gitleaks git mode when gitleaks-history is true, and strips author data', async () => {
    const calls: RecordedCall[] = [];
    await go({ inputs: { 'gitleaks-history': 'true' }, calls, scans: { trivy: 'nosarif', semgrep: 'nosarif', gitleaks: fixtureText('gitleaks', ws()) } });
    expect(calls.find((c) => c.cmd === 'gitleaks')!.args[0]).toBe('git');
    const body = uploads()[0]!.body;
    expect(body).not.toMatch(/jane|Jane Dev|commitMessage|4b825dc6|2026-10-01T12/);
  });

  it('cleans up the raw SARIF temp dir', async () => {
    await go();
    expect(readdirSync(dir).filter((f) => f.startsWith('onequeue-'))).toEqual([]);
  });
});

describe('api key handling', () => {
  it('masks the key and never prints it', async () => {
    await go({ scenario: SCENARIOS.error500 });
    expect(lines[0]).toBe(`::add-mask::${KEY}`);
    expect(lines.slice(1).join('\n')).not.toContain(KEY);
  });

  it('empty key (fork PR), upload mode: warns, skips upload, runs only gitleaks, exits 0', async () => {
    const calls: RecordedCall[] = [];
    server = await startMockServer(SCENARIOS.accepted);
    const code = await run({
      env: baseEnv({ 'api-key': '', 'api-url': server.url }),
      write: (l) => lines.push(l),
      runCommand: fakeRunner({ gitleaks: fixtureText('gitleaks', ws()) }, calls),
    });
    expect(code).toBe(0);
    expect(server.requests).toHaveLength(0);
    expect(calls.map((c) => c.cmd)).toEqual(['gitleaks']);
    expect(out()).toMatch(/::warning::OneQueue api-key is empty/);
    expect(out()).not.toContain('::add-mask::');
    expect(summary()).toContain('skipped: no api-key');
  });

  it('empty key, gate mode, clean: exits 0', async () => {
    const code = await run({
      env: baseEnv({ 'api-key': '', mode: 'gate' }),
      write: (l) => lines.push(l),
      runCommand: fakeRunner({ gitleaks: cleanGitleaks() }),
    });
    expect(code).toBe(0);
  });

  it('empty key, gate mode, Gitleaks finding: local hard rule fails the build', async () => {
    const code = await run({
      env: baseEnv({ 'api-key': '', mode: 'gate' }),
      write: (l) => lines.push(l),
      runCommand: fakeRunner({ gitleaks: fixtureText('gitleaks', ws()) }),
    });
    expect(code).toBe(1);
    expect(out()).toMatch(/::error::OneQueue gate failed: Gitleaks found 2 secret/);
    expect(out()).not.toContain(FAKE_TOKEN);
  });
});

describe('gate mode', () => {
  const gate = (extra: Record<string, string> = {}) => ({ mode: 'gate', ...extra });

  it('verdict pass -> exit 0', async () => {
    expect(await go({ scenario: SCENARIOS.pass, inputs: gate() })).toBe(0);
    expect(summary()).toContain('**Gate result:** pass');
    expect(outputs()).toContain('verdict=pass');
  });

  it('verdict fail -> exit 1 with a clear message', async () => {
    expect(await go({ scenario: SCENARIOS.fail, inputs: gate() })).toBe(1);
    expect(out()).toMatch(/::error::OneQueue gate failed: 2 critical findings exceed fail-on=critical \(https:\/\/app\.example\.com/);
  });

  it('sends fail-on to the server', async () => {
    await go({ scenario: SCENARIOS.pass, inputs: gate({ 'fail-on': 'high' }) });
    expect(uploads()[0]!.json.failOn).toBe('high');
    expect(uploads()[0]!.json.mode).toBe('gate');
  });

  it('verdict 404 right after upload is pending, then pass -> exit 0', async () => {
    const nf = { status: 404, body: { error: { code: 'not_found', message: 'Not found' } } };
    const scenario = { upload: SCENARIOS.pass.upload, verdict: [nf, nf, { status: 200, body: { id: 'upl_test123', status: 'pass' } }] };
    expect(await go({ scenario, inputs: gate() })).toBe(0);
    expect(server!.requests.filter((r) => r.method === 'GET')).toHaveLength(3);
    expect(outputs()).toContain('verdict=pass');
  });

  it('verdict 404 until gate-timeout follows on-timeout (fail) -> exit 1', async () => {
    const scenario = { upload: SCENARIOS.pass.upload, verdict: [{ status: 404, body: { error: { code: 'not_found', message: 'Not found' } } }] };
    expect(await go({ scenario, inputs: gate({ 'on-timeout': 'fail' }) })).toBe(1);
    expect(out()).toMatch(/no verdict before gate-timeout/);
  });

  it('timeout + on-timeout=pass -> exit 0 with warning', async () => {
    expect(await go({ scenario: SCENARIOS.timeout, inputs: gate({ 'gate-timeout': '6' }) })).toBe(0);
    expect(out()).toMatch(/::warning::OneQueue gate passed without a server verdict: no verdict before gate-timeout/);
    expect(server!.requests.filter((r) => r.method === 'GET')).toHaveLength(3);
  });

  it('timeout + on-timeout=fail -> exit 1', async () => {
    expect(await go({ scenario: SCENARIOS.timeout, inputs: gate({ 'gate-timeout': '4', 'on-timeout': 'fail' }) })).toBe(1);
    expect(out()).toMatch(/::error::OneQueue gate failed: no verdict before gate-timeout \(on-timeout: fail\)/);
  });

  it('upload 500 follows on-timeout (pass)', async () => {
    expect(await go({ scenario: SCENARIOS.error500, inputs: gate() })).toBe(0);
  });

  it('upload 500 follows on-timeout (fail)', async () => {
    expect(await go({ scenario: SCENARIOS.error500, inputs: gate({ 'on-timeout': 'fail' }) })).toBe(1);
  });

  it('with an api-key, Gitleaks findings do not fail the build locally: the server verdict decides', async () => {
    const scans = { trivy: fixtureText('trivy', ws()), semgrep: fixtureText('semgrep', ws()), gitleaks: fixtureText('gitleaks', ws()) };
    expect(await go({ scenario: SCENARIOS.pass, inputs: gate({ 'fail-on': 'none' }), scans })).toBe(0);
    expect(out()).toMatch(/Gitleaks found 2 secret\(s\); the server verdict/);
    expect(out()).not.toMatch(/::error::/);
    assertNoLeak(uploads()[0]!.body);
    assertNoLeak(out());
  });

  it('invalid inputs fail fast in gate mode', async () => {
    expect(await go({ inputs: gate({ 'fail-on': 'medium' }) })).toBe(1);
    expect(uploads()).toHaveLength(0);
  });
});

describe('inputs', () => {
  it('invalid inputs only warn in upload mode', async () => {
    expect(await go({ inputs: { 'fail-on': 'medium', scanners: 'trivy,nope' } })).toBe(0);
    expect(out()).toMatch(/::warning::Unknown scanner "nope"/);
    expect(uploads()).toHaveLength(1);
  });

  it('unknown mode is a configuration error', async () => {
    expect(await go({ inputs: { mode: 'block' } })).toBe(1);
  });

  it('refuses plain http to a non-local API (key would travel in clear text)', async () => {
    expect(await go({ inputs: { 'api-url': 'http://api.example.com', mode: 'gate' } })).toBe(1);
  });
});

describe('dry run', () => {
  const payloadPath = (f = 'onequeue-payload.json') => join(ws(), f);
  const noNetwork = () => {
    const calls: string[] = [];
    const f = (async (url: string) => {
      calls.push(String(url));
      throw new Error('network must not be used in a dry run');
    }) as unknown as typeof fetch;
    return { f, calls };
  };

  async function dry(inputs: Record<string, string> = {}, scans?: Partial<Record<string, string>>, apiKey = KEY) {
    const net = noNetwork();
    const code = await run({
      env: baseEnv({ 'api-key': apiKey, 'dry-run': 'true', ...inputs }),
      write: (l) => lines.push(l),
      runCommand: fakeRunner(scans ?? { trivy: fixtureText('trivy', ws()), semgrep: fixtureText('semgrep', ws()), gitleaks: cleanGitleaks() }),
      fetch: net.f,
      sleep: async () => {},
      backoffMs: 1,
    });
    return { code, netCalls: net.calls };
  }

  it('writes the exact JSON that a real run gzips and uploads, and makes no network call', async () => {
    const { code, netCalls } = await dry();
    expect(code).toBe(0);
    expect(netCalls).toEqual([]);
    const written = readFileSync(payloadPath(), 'utf8');

    // Same inputs without dry-run: the server receives gzip(written), byte for byte.
    expect(await go()).toBe(0);
    const req = uploads()[0]!;
    expect(gunzipSync(req.raw).toString('utf8')).toBe(written);
    expect(OneQueueClient.encode(JSON.parse(written)).equals(req.raw)).toBe(true);
    expect(JSON.parse(written)).toMatchObject({ schemaVersion: 1, mode: 'upload', failOn: 'critical', sarif: { version: '2.1.0' } });
  });

  it('writes to a custom output-file inside the workspace', async () => {
    expect((await dry({ 'output-file': 'reports/oq.json' })).code).toBe(0);
    expect(JSON.parse(readFileSync(payloadPath('reports/oq.json'), 'utf8')).schemaVersion).toBe(1);
    expect(outputs()).toContain('upload-id=\n');
    expect(outputs()).toContain('verdict=n/a');
    expect(summary()).toContain('dry run: payload written to reports/oq.json');
  });

  it('keeps every redaction guarantee in the written file', async () => {
    const hostile = (t: 'trivy' | 'semgrep' | 'gitleaks') => JSON.stringify(makeHostile(JSON.parse(fixtureText(t, ws())), PLAIN_SECRET));
    expect((await dry({}, { trivy: hostile('trivy'), semgrep: hostile('semgrep'), gitleaks: hostile('gitleaks') })).code).toBe(0);
    const written = readFileSync(payloadPath(), 'utf8');
    assertNoLeak(written, [FAKE_TOKEN, PLAIN_SECRET, KEY]);
    expect(lines[0]).toBe(`::add-mask::${KEY}`);
    expect(lines.slice(1).join('\n')).not.toContain(KEY);
  });

  it('runs every enabled scanner and writes the payload even without an api-key', async () => {
    const calls: RecordedCall[] = [];
    const code = await run({
      env: baseEnv({ 'api-key': '', 'dry-run': 'true' }),
      write: (l) => lines.push(l),
      runCommand: fakeRunner({ trivy: fixtureText('trivy', ws()), semgrep: fixtureText('semgrep', ws()), gitleaks: cleanGitleaks() }, calls),
      fetch: noNetwork().f,
    });
    expect(code).toBe(0);
    expect(calls.map((c) => c.cmd).sort()).toEqual(['gitleaks', 'semgrep', 'trivy']);
    expect(existsSync(payloadPath())).toBe(true);
  });

  it('never fails the build in gate mode, even with Gitleaks findings', async () => {
    const r = await dry({ mode: 'gate', 'on-timeout': 'fail' }, { trivy: fixtureText('trivy', ws()), semgrep: fixtureText('semgrep', ws()), gitleaks: fixtureText('gitleaks', ws()) });
    expect(r.code).toBe(0);
    expect(r.netCalls).toEqual([]);
    expect(out()).toMatch(/::warning::Gitleaks found 2 secret\(s\)\. A dry run does not fail the build; gate mode decides about secrets as described in the README/);
    expect(out()).not.toContain('::error::');
    expect(JSON.parse(readFileSync(payloadPath(), 'utf8')).mode).toBe('gate');
  });

  it('never fails the build on invalid inputs in gate mode or an unknown mode', async () => {
    expect((await dry({ mode: 'gate', 'fail-on': 'medium' })).code).toBe(0);
    expect((await dry({ mode: 'block' })).code).toBe(0);
    expect(out()).not.toContain('::error::');
  });

  it('never fails the build when the file cannot be written', async () => {
    mkdirSync(payloadPath(), { recursive: true }); // a directory where the file should go
    expect((await dry()).code).toBe(0);
    expect(out()).toMatch(/::warning::OneQueue dry run: could not write/);
  });

  it('refuses to write through a symlink and falls back on unsafe paths', async () => {
    mkdirSync(ws(), { recursive: true });
    symlinkSync(join(dir, 'elsewhere.json'), payloadPath());
    expect((await dry()).code).toBe(0);
    expect(existsSync(join(dir, 'elsewhere.json'))).toBe(false);
    expect(out()).toMatch(/symbolic link/);

    lines = [];
    expect((await dry({ 'output-file': '../escape.json' })).code).toBe(0);
    expect(existsSync(join(dir, 'escape.json'))).toBe(false);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// Secrets in gate mode: three cases
//   1. api-key present: the server verdict decides (baseline, triage, policy; new secrets still fail).
//   2. no api-key (fork PR): only secrets on lines the PR changed fail the build.
//   3. a .gitleaksignore in the repository is honored.

const gate = (extra: Record<string, string> = {}) => ({ mode: 'gate', ...extra });
const BASE_SHA = 'c'.repeat(40);
// config/settings.py:3 (the github-pat finding) and .env:1 (the generic-api-key finding) are the two findings in the fixture.
const diffOf = (...hunks: [string, string][]) => hunks.map(([file, range]) => `diff --git a/${file} b/${file}\n--- a/${file}\n+++ b/${file}\n@@ -0,0 ${range} @@\n`).join('');

async function forkPr(opts: { diff: string | null | 'throw'; event?: 'pull_request' | 'push'; baseSha?: string | null; history?: boolean; calls?: RecordedCall[] }): Promise<number> {
  const env = baseEnv({ 'api-key': '', mode: 'gate', ...(opts.history ? { 'gitleaks-history': 'true' } : {}) }, { GITHUB_EVENT_NAME: opts.event ?? 'pull_request' });
  if (opts.baseSha !== null) {
    const ev = JSON.parse(readFileSync(env.GITHUB_EVENT_PATH!, 'utf8'));
    ev.pull_request.base.sha = opts.baseSha ?? BASE_SHA;
    writeFileSync(env.GITHUB_EVENT_PATH!, JSON.stringify(ev));
  }
  server = await startMockServer(SCENARIOS.accepted);
  const code = await run({
    env,
    write: (l) => lines.push(l),
    runCommand: fakeRunner({ gitleaks: fixtureText('gitleaks', ws()) }, opts.calls),
    gitDiff: async () => {
      if (opts.diff === 'throw') throw new Error('git exploded');
      return opts.diff;
    },
  });
  expect(server.requests).toHaveLength(0); // nothing is ever uploaded without a key
  return code;
}

describe('secrets: with an api-key the server verdict decides', () => {
  const scans = () => ({ trivy: 'nosarif', semgrep: 'nosarif', gitleaks: fixtureText('gitleaks', ws()) });
  it('server pass (baseline / triaged / allowed by policy): the build passes although Gitleaks found secrets', async () => {
    expect(await go({ scenario: SCENARIOS.pass, inputs: gate(), scans: scans() })).toBe(0);
    expect(out()).toMatch(/Gitleaks found 2 secret\(s\); the server verdict \(baseline, triage and build rules\) allows them/);
  });
  it('server fail (a new secret, or one the policy rejects): the build fails with the server reason', async () => {
    expect(await go({ scenario: SCENARIOS.fail, inputs: gate(), scans: scans() })).toBe(1);
    expect(out()).toMatch(/::error::OneQueue gate failed/);
  });
  it('no verdict in time: on-timeout decides, and the unchecked secrets are reported', async () => {
    expect(await go({ scenario: SCENARIOS.timeout, inputs: gate({ 'gate-timeout': '4' }), scans: scans() })).toBe(0);
    expect(out()).toMatch(/could not be checked against the baseline/);
    expect(await go({ scenario: SCENARIOS.timeout, inputs: gate({ 'gate-timeout': '4', 'on-timeout': 'fail' }), scans: scans() })).toBe(1);
  });
});

describe('secrets: without an api-key only lines changed by the pull request count', () => {
  it('a secret on a changed line fails the build', async () => {
    const code = await forkPr({ diff: diffOf(['config/settings.py', '+1,5']) });
    expect(code).toBe(1);
    expect(out()).toMatch(/::error::OneQueue gate failed: Gitleaks found 1 secret\(s\) in lines changed by this pull request/);
    expect(out()).toMatch(/::warning::Gitleaks also found 1 secret\(s\) outside the lines changed/);
    expect(out()).not.toContain(FAKE_TOKEN);
  });
  it('secrets that were already there (not on changed lines) do not fail the build', async () => {
    const code = await forkPr({ diff: diffOf(['README.md', '+1,3'], ['config/settings.py', '+8,2']) });
    expect(code).toBe(0);
    expect(out()).not.toMatch(/::error::/);
    expect(out()).toMatch(/::warning::Gitleaks also found 2 secret\(s\) outside the lines changed/);
  });
  it('a new file with a secret fails the build', async () => {
    expect(await forkPr({ diff: diffOf(['.env', '+1,1']) })).toBe(1);
  });
  it('fails closed when the diff cannot be read: every secret in the workspace counts', async () => {
    expect(await forkPr({ diff: null })).toBe(1);
    expect(out()).toMatch(/Could not read the pull request diff/);
    expect(out()).toMatch(/::error::OneQueue gate failed: Gitleaks found 2 secret\(s\) in the workspace/);
  });
  it('fails closed when reading the diff throws', async () => {
    expect(await forkPr({ diff: 'throw' })).toBe(1);
  });
  it('fails closed when the event has no base commit', async () => {
    expect(await forkPr({ diff: '', baseSha: null })).toBe(1);
    expect(out()).toMatch(/in the workspace/);
  });
  it('outside a pull request there is no diff, so every secret in the workspace counts', async () => {
    expect(await forkPr({ diff: '', event: 'push' })).toBe(1);
  });
  it('history mode counts a finding when its file changed in the PR', async () => {
    expect(await forkPr({ history: true, diff: diffOf(['config/settings.py', '+90,1']) })).toBe(1);
    lines = [];
    expect(await forkPr({ history: true, diff: diffOf(['unrelated.py', '+1,1']) })).toBe(0);
  });
  it('a clean scan passes without asking for the diff', async () => {
    let asked = false;
    const code = await run({
      env: baseEnv({ 'api-key': '', mode: 'gate' }),
      write: (l) => lines.push(l),
      runCommand: fakeRunner({ gitleaks: cleanGitleaks() }),
      gitDiff: async () => ((asked = true), ''),
    });
    expect(code).toBe(0);
    expect(asked).toBe(false);
  });
  it('upload mode only warns, as before', async () => {
    server = await startMockServer(SCENARIOS.accepted);
    const code = await run({ env: baseEnv({ 'api-key': '' }), write: (l) => lines.push(l), runCommand: fakeRunner({ gitleaks: fixtureText('gitleaks', ws()) }) });
    expect(code).toBe(0);
  });
});

describe('secrets: .gitleaksignore', () => {
  const ignoreArgs = (calls: RecordedCall[]) => {
    const a = calls.find((c) => c.cmd === 'gitleaks')!.args;
    return a[a.indexOf('--gitleaks-ignore-path') + 1];
  };
  it('tells Gitleaks to read the ignore file from the repository, in dir and git mode', async () => {
    for (const history of [false, true]) {
      const calls: RecordedCall[] = [];
      await go({ inputs: history ? { 'gitleaks-history': 'true' } : {}, calls, scans: { trivy: 'nosarif', semgrep: 'nosarif', gitleaks: cleanGitleaks() } });
      expect(ignoreArgs(calls)).toBe(ws());
    }
  });
  it('says it is honoring the file, counts its entries, and never prints them', async () => {
    mkdirSync(ws(), { recursive: true });
    writeFileSync(join(ws(), '.gitleaksignore'), '# accepted: test fixture\n\nconfig/settings.py:github-pat:3\n.env:generic-api-key:1\n');
    expect(await go({ scans: { trivy: 'nosarif', semgrep: 'nosarif', gitleaks: cleanGitleaks() } })).toBe(0);
    expect(out()).toMatch(/Honoring \.gitleaksignore \(2 entries\)/);
    expect(out()).not.toContain('config/settings.py:github-pat');
  });
  it('is silent when there is no ignore file', async () => {
    mkdirSync(ws(), { recursive: true });
    await go({ scans: { trivy: 'nosarif', semgrep: 'nosarif', gitleaks: cleanGitleaks() } });
    expect(out()).not.toMatch(/gitleaksignore/);
  });
  it('findings Gitleaks leaves out because of the file are neither uploaded nor counted', async () => {
    // Gitleaks applies the file itself; what the action sees is the report without those findings.
    mkdirSync(ws(), { recursive: true });
    writeFileSync(join(ws(), '.gitleaksignore'), 'config/settings.py:github-pat:3\n.env:generic-api-key:1\n');
    expect(await go({ scenario: SCENARIOS.pass, inputs: gate(), scans: { trivy: 'nosarif', semgrep: 'nosarif', gitleaks: cleanGitleaks() } })).toBe(0);
    expect(uploads()[0]!.body).not.toContain('github-pat');
  });
});
