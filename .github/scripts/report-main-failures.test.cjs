const { test } = require('node:test');
const assert = require('node:assert/strict');
const { reportsForJob, trustedRun, clean, main } = require('./report-main-failures.cjs');
const { mkdtempSync, writeFileSync, readFileSync, rmSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join, resolve } = require('node:path');
const { spawnSync } = require('node:child_process');

const run = { id: 42, run_attempt: 1, head_sha: 'abc', head_branch: 'main', event: 'push',
  repository: { full_name: 'owner/repo' }, head_repository: { full_name: 'owner/repo' },
  path: '.github/workflows/publish.yml', html_url: 'https://github.com/owner/repo/actions/runs/42' };
const step = { name: 'smoke', number: 2, conclusion: 'failure',
  started_at: '2026-09-05T00:00:00Z', completed_at: '2026-09-05T00:00:03Z' };
const job = { id: 7, name: 'publish', conclusion: 'failure', steps: [step], html_url: 'https://github.com/job/7' };
const log = text => `2026-09-05T00:00:01.000Z ${text}`;

test('compatibility diagnostics survive same-second post-job cleanup', () => {
  const diagnostic = "CompatibilityError: Hindsight OpenClaw-facing upstream source changed; " +
    "review endpoint/request/response compatibility and refresh inventory: ['client', 'facade_spec']";
  const text = [log(diagnostic), log('##[error]Process completed with exit code 1.'),
    ...Array.from({ length: 40 }, () => '2026-09-05T00:00:03.500Z Post job cleanup.')].join('\n');
  const report = reportsForJob(run, job, text)[0];
  assert.ok(report.body.includes(diagnostic));
  assert.doesNotMatch(report.body, /Post job cleanup|diagnostics incomplete|No reliable error signature/);
  assert.equal(report.key, reportsForJob({ ...run, id: 99 }, job, text)[0].key);
});

test('coverage handoff failures retain actionable diagnostics before Sonar analysis', () => {
  const sonar = { ...job, name: 'sonar', steps: [{ ...step, name: 'Verify authoritative coverage' }] };
  const diagnostic = 'CoverageEvidenceError: coverage producer context mismatch; rerun authoritative main CI.';
  const report = reportsForJob(run, sonar, log(diagnostic))[0];
  assert.ok(report.body.includes(diagnostic));
  assert.doesNotMatch(report.body, /No reliable error signature/);
  assert.equal(report.key, reportsForJob({ ...run, id: 99 }, sonar, log(diagnostic))[0].key);
  assert.notEqual(report.key, reportsForJob(run, sonar,
    log('CoverageEvidenceError: coverage XML checksum mismatch; rerun authoritative main CI.'))[0].key);
});

test('same exact error reuses signature across runs, different error does not', () => {
  const first = reportsForJob(run, job, log('ValueError: invalid bank'))[0];
  const repeated = reportsForJob({ ...run, id: 50 }, job, log('ValueError: invalid bank'))[0];
  const different = reportsForJob(run, job, log('ValueError: missing scope'))[0];
  assert.equal(first.key, repeated.key);
  assert.notEqual(first.occurrence, repeated.occurrence);
  assert.notEqual(first.key, different.key);
});

test('exit-only failures are isolated by run and attempt', () => {
  const text = log('##[error]Process completed with exit code 1.');
  const first = reportsForJob(run, job, text)[0];
  assert.notEqual(first.key, reportsForJob({ ...run, id: 43 }, job, text)[0].key);
  assert.notEqual(first.key, reportsForJob({ ...run, run_attempt: 2 }, { ...job, id: 8 }, text)[0].key);
  assert.match(first.body, /No reliable error signature/);
});

test('independent failed tests produce independent issues', () => {
  const text = [log('FAILED tests/test_x.py::test_a - AssertionError: 200 != 403'),
    log('FAILED tests/test_x.py::test_b - ValueError: invalid bank')].join('\n');
  assert.equal(reportsForJob(run, job, text).length, 2);
});

function qualityReportFixture(jobs, logs) {
  const writes = [];
  const execute = (command, args) => {
    if (command === 'bash') {
      writes.push(readFileSync(args[1], 'utf8'));
      return '';
    }
    const path = args[1];
    if (path.endsWith('/actions/runs/42')) return JSON.stringify({ ...run, conclusion: 'failure' });
    if (path === '/repos/owner/repo') return JSON.stringify({ default_branch: 'main' });
    if (path.includes('/jobs?')) return JSON.stringify([{ jobs }]);
    if (path.includes('/issues?')) return JSON.stringify([[]]);
    const id = path.match(/\/actions\/jobs\/(\d+)\/logs$/)?.[1];
    if (id && id in logs) return logs[id];
    throw new Error(`Unexpected API: ${path}`);
  };
  const reports = main({ GITHUB_REPOSITORY: 'owner/repo', GITHUB_RUN_ID: '42' }, execute, () => {});
  assert.equal(writes.length, reports.length);
  return reports;
}

const qualityWorker = { ...job, name: 'quality / python', steps: [{ ...step, name: 'Tests and coverage' }] };
const qualityGate = { ...job, id: 8, name: 'quality / checks', steps: [{ ...step, name: 'Require every quality gate' }] };
const workerFailure = log('FAILED tests/test_example.py::test_example - AssertionError: regression');
const aggregateFailure = log('##[error]python: expected success, got failure');

test('quality status failures reuse reported worker causes regardless of API job order', () => {
  for (const jobs of [[qualityGate, qualityWorker], [qualityWorker, qualityGate]]) {
    const reports = qualityReportFixture(jobs, { 7: workerFailure, 8: aggregateFailure });
    assert.equal(reports.length, 1);
    assert.equal(reports[0].key, reportsForJob(run, qualityWorker, workerFailure)[0].key);
    assert.match(reports[0].body, /AssertionError: regression/);
  }
  const unrelated = log('FAILED tests/test_other.py::test_other - ValueError: another cause');
  const reports = qualityReportFixture([qualityGate, qualityWorker], { 7: unrelated, 8: aggregateFailure });
  assert.equal(reports.length, 1);
  assert.notEqual(reports[0].key, reportsForJob(run, qualityWorker, workerFailure)[0].key);
});

test('quality status suppression preserves independent worker errors and aggregate faults', () => {
  const ui = { ...qualityWorker, id: 9, name: 'quality / ui' };
  const reports = qualityReportFixture([qualityGate, ui, qualityWorker], {
    7: workerFailure, 9: log('TypeError: UI build failed'),
    8: [aggregateFailure, log('##[error]ui: expected success, got failure'),
      log('##[error]release: expected success, got missing')].join('\n'),
  });
  assert.equal(reports.length, 3);
  const aggregate = reports.find(report => report.body.includes('- Job / step: quality / checks'));
  assert.match(aggregate.body, /release: expected success, got missing/);
  assert.doesNotMatch(aggregate.body, /python: expected|ui: expected/);
  assert.ok(reports.some(report => report.body.includes('AssertionError: regression')));
  assert.ok(reports.some(report => report.body.includes('TypeError: UI build failed')));
});

test('aggregate-only failures, missing results and unexpected gates remain actionable', () => {
  for (const fault of [aggregateFailure,
    log('##[error]python: expected success, got missing'),
    log('##[error]python: expected success, got null'),
    log('##[error]python: expected success, got skipped'),
    log('##[error]python: expected success, got cancelled'),
    log('##[error]container: expected skipped, got failure'),
    log('##[error]Unexpected quality gate: unreviewed'),
    log('TypeError: Cannot convert undefined or null to object')]) {
    const alone = qualityReportFixture([qualityGate], { 8: fault });
    assert.equal(alone.length, 1);
    const mixed = qualityReportFixture([qualityWorker, qualityGate], {
      7: workerFailure, 8: [aggregateFailure, fault].join('\n'),
    });
    assert.equal(mixed.length, fault === aggregateFailure ? 1 : 2);
  }
});

test('quality correlation does not cross release validation scopes or hide setup failures', () => {
  const scopedWorker = { ...qualityWorker, name: 'validate main / quality / python' };
  const scopedGate = { ...qualityGate, name: 'validate main / quality / checks' };
  assert.equal(qualityReportFixture([scopedGate, scopedWorker], { 7: workerFailure, 8: aggregateFailure }).length, 1);
  const candidateGate = { ...qualityGate, name: 'validate and publish candidate / quality / checks' };
  assert.equal(qualityReportFixture([candidateGate, scopedWorker], { 7: workerFailure, 8: aggregateFailure }).length, 2);
  const setupGate = { ...qualityGate, steps: [{ ...step, name: 'Set up job' }] };
  assert.equal(qualityReportFixture([setupGate, qualityWorker], { 7: workerFailure, 8: aggregateFailure }).length, 2);
  for (const conclusion of ['timed_out', 'action_required', 'startup_failure']) {
    assert.equal(qualityReportFixture([{ ...qualityGate, conclusion }, qualityWorker], { 7: workerFailure, 8: aggregateFailure }).length, 2);
  }
  for (const conclusion of ['success', 'skipped', 'cancelled', null]) {
    assert.equal(qualityReportFixture([{ ...qualityWorker, conclusion }, qualityGate], { 8: aggregateFailure }).length, 1);
  }
  assert.equal(qualityReportFixture([qualityWorker, { ...qualityGate, steps: [] }], { 7: workerFailure, 8: '' }).length, 2);
});

const hindsightWorker = { ...qualityWorker, id: 10, name: 'quality / hindsight', steps: [{ ...step, name: 'Resolve Hindsight once' }] };
const skippedPython = { ...qualityWorker, conclusion: 'skipped' };
const skippedContainer = { ...qualityWorker, id: 9, name: 'quality / container', conclusion: 'skipped' };
const hindsightFailure = log('ValueError: Hindsight resolution failed');
const dependencySkips = [log('##[error]hindsight: expected success, got failure'),
  log('##[error]python: expected success, got skipped'),
  log('##[error]container: expected success, got skipped')].join('\n');

test('reported Hindsight failures cover confirmed dependent skips regardless of job ordering', () => {
  for (const jobs of [[qualityGate, skippedPython, skippedContainer, hindsightWorker],
    [hindsightWorker, skippedContainer, skippedPython, qualityGate]]) {
    const reports = qualityReportFixture(jobs, { 10: hindsightFailure, 8: dependencySkips });
    assert.equal(reports.length, 1);
    assert.match(reports[0].body, /ValueError: Hindsight resolution failed/);
  }
});

test('a reported test shard covers its aggregate failure and the skipped coverage job', () => {
  const shard = { ...qualityWorker, id: 11, name: 'quality / python-tests (2)', steps: [{ ...step, name: 'Run test shard' }] };
  const coverage = { ...qualityWorker, id: 12, name: 'quality / python-coverage', conclusion: 'skipped' };
  const aggregate = [log('##[error]python-tests: expected success, got failure'),
    log('##[error]python-coverage: expected success, got skipped')].join('\n');
  const reports = qualityReportFixture([qualityGate, coverage, shard], { 11: workerFailure, 8: aggregate });
  assert.equal(reports.length, 1);
  assert.match(reports[0].body, /quality \/ python-tests \(2\)/);
  for (const jobs of [[qualityGate, coverage], [qualityGate, coverage, { ...shard, name: `validate main / ${shard.name}` }]]) {
    const separate = qualityReportFixture(jobs, { 11: workerFailure, 8: aggregate });
    assert.ok(separate.some(report => report.body.includes('- Job / step: quality / checks')));
  }
  const failedCoverage = { ...coverage, conclusion: 'failure', steps: [{ ...step, name: 'Complete test suite and coverage' }] };
  assert.equal(qualityReportFixture([qualityGate, failedCoverage], { 12: log('TestShardError: a shard is missing'),
    8: log('##[error]python-coverage: expected success, got failure') }).length, 1);
});

test('dependent skips remain actionable without a reported same-scope Hindsight cause', () => {
  for (const cause of [[], [{ ...hindsightWorker, conclusion: 'success' }],
    [{ ...hindsightWorker, conclusion: 'cancelled' }],
    [{ ...hindsightWorker, name: 'validate main / quality / hindsight' }]]) {
    const reports = qualityReportFixture([qualityGate, skippedPython, skippedContainer, ...cause],
      { 10: hindsightFailure, 8: dependencySkips });
    const aggregate = reports.find(report => report.body.includes('- Job / step: quality / checks'));
    assert.ok(aggregate);
    assert.match(aggregate.body, /python: expected success, got skipped/);
    assert.match(aggregate.body, /container: expected success, got skipped/);
  }
  for (const dependent of [null, { ...skippedPython, conclusion: null },
    { ...skippedPython, conclusion: 'success' }]) {
    const reports = qualityReportFixture([hindsightWorker, qualityGate, ...(dependent ? [dependent] : [])],
      { 10: hindsightFailure, 8: log('##[error]python: expected success, got skipped') });
    assert.equal(reports.length, 2);
  }
});

test('Hindsight skip correlation preserves independent, missing and mixed aggregate faults', () => {
  for (const fault of [log('##[error]ui: expected success, got skipped'),
    log('##[error]release: expected success, got skipped'),
    log('##[error]security: expected success, got skipped'),
    log('##[error]python: expected success, got missing'),
    log('##[error]python: expected success, got null'),
    log('##[error]container: expected skipped, got failure'),
    log('##[error]Unexpected quality gate: unreviewed')]) {
    const reports = qualityReportFixture([qualityGate, skippedPython, skippedContainer, hindsightWorker],
      { 10: hindsightFailure, 8: `${dependencySkips}\n${fault}` });
    assert.equal(reports.length, 2);
    const aggregate = reports.find(report => report.body.includes('- Job / step: quality / checks'));
    assert.ok(aggregate.body.includes(fault.split('Z ')[1]));
    assert.doesNotMatch(aggregate.body, /hindsight: expected success, got failure|python: expected success, got skipped|container: expected success, got skipped/);
  }
});

test('passed steps and shell command echoes cannot supply the failure signature', () => {
  const text = '2026-09-04T23:59:59Z ValueError: unrelated\n' + log('echo ValueError: not an error');
  assert.match(reportsForJob(run, job, text)[0].body, /No reliable error signature/);
});

test('smoke assertion groups on backend, check and exact message', () => {
  const smoke = storage => log('HMR_FAILURE_JSON=' + JSON.stringify({ mode: 'fake', storage,
    check: 'readiness', message: 'expected HTTP 200; actual HTTP 503' }));
  assert.notEqual(reportsForJob(run, job, smoke('sqlite'))[0].key,
    reportsForJob(run, job, smoke('postgres'))[0].key);
});

test('a known smoke assertion does not hide another backend startup failure', () => {
  const smoke = (storage, message) => log('HMR_FAILURE_JSON=' + JSON.stringify({ mode: 'fake',
    storage, check: 'readiness', message }));
  const text = [smoke('sqlite', 'HTTP 503'), smoke('postgres', '')].join('\n');
  const reports = reportsForJob(run, job, text);
  assert.equal(reports.length, 2);
  const next = reportsForJob({ ...run, id: 43 }, job, text);
  assert.equal(reports[0].key, next[0].key);
  assert.notEqual(reports[1].key, next[1].key);
  assert.match(reports[1].body, /No reliable error signature/);
});

test('cancelled runs and non-failing jobs never produce reports', () => {
  assert.deepEqual(reportsForJob({ ...run, conclusion: 'cancelled' }, job, log('ValueError: invalid')), []);
  for (const conclusion of ['cancelled', 'skipped', 'success', 'neutral', null]) {
    assert.deepEqual(reportsForJob(run, { ...job, conclusion }, log('ValueError: invalid')), []);
  }
});

test('real job failures remain actionable without failed steps or logs', () => {
  for (const conclusion of ['failure', 'timed_out', 'action_required', 'startup_failure']) {
    const result = reportsForJob(run, { ...job, steps: [], conclusion }, '');
    assert.equal(result.length, 1);
    assert.match(result[0].body, /Job logs unavailable/);
    assert.ok(result[0].body.includes(`- Conclusion: ${conclusion}`));
  }
});

test('a cancelled run exits before fetching jobs, logs or issues', () => {
  const execute = (command, args) => {
    assert.equal(command, 'gh');
    if (args[1].endsWith('/actions/runs/42')) return JSON.stringify({ ...run, conclusion: 'cancelled' });
    if (args[1] === '/repos/owner/repo') return JSON.stringify({ default_branch: 'main' });
    throw new Error(`Unexpected API: ${args[1]}`);
  };
  assert.deepEqual(main({ GITHUB_REPOSITORY: 'owner/repo', GITHUB_RUN_ID: '42' }, execute), []);
});

test('a failed workflow reports real errors without downloading cancelled or skipped jobs', () => {
  const execute = (command, args) => {
    if (command === 'bash') return '';
    const path = args[1];
    if (path.endsWith('/actions/runs/42')) return JSON.stringify({ ...run, conclusion: 'failure' });
    if (path === '/repos/owner/repo') return JSON.stringify({ default_branch: 'main' });
    if (path.includes('/jobs?')) return JSON.stringify([{ jobs: [job,
      { ...job, id: 8, conclusion: 'cancelled' }, { ...job, id: 9, conclusion: 'skipped' }] }]);
    if (path.includes('/issues?')) return JSON.stringify([[]]);
    if (path === '/repos/owner/repo/actions/jobs/7/logs') return log('ValueError: invalid bank');
    throw new Error(`Unexpected API: ${path}`);
  };
  const reports = main({ GITHUB_REPOSITORY: 'owner/repo', GITHUB_RUN_ID: '42' }, execute);
  assert.equal(reports.length, 1);
  assert.match(reports[0].body, /ValueError: invalid bank/);
});

test('cancellation during log collection prevents pending issue writes', () => {
  let reads = 0;
  const execute = (command, args) => {
    assert.equal(command, 'gh');
    const path = args[1];
    if (path.endsWith('/actions/runs/42')) return JSON.stringify({ ...run,
      conclusion: reads++ ? 'cancelled' : null });
    if (path === '/repos/owner/repo') return JSON.stringify({ default_branch: 'main' });
    if (path.includes('/jobs?')) return JSON.stringify([{ jobs: [job] }]);
    if (path.includes('/issues?')) return JSON.stringify([[]]);
    if (path.endsWith('/logs')) return log('ValueError: invalid bank');
    throw new Error(`Unexpected API: ${path}`);
  };
  assert.deepEqual(main({ GITHUB_REPOSITORY: 'owner/repo', GITHUB_RUN_ID: '42' }, execute), []);
});

test('cancellation after the first issue prevents remaining issue writes', () => {
  let writes = 0;
  const execute = (command, args) => {
    if (command === 'bash') {
      writes += 1;
      return '';
    }
    const path = args[1];
    if (path.endsWith('/actions/runs/42')) return JSON.stringify({ ...run,
      conclusion: writes ? 'cancelled' : null });
    if (path === '/repos/owner/repo') return JSON.stringify({ default_branch: 'main' });
    if (path.includes('/jobs?')) return JSON.stringify([{ jobs: [job] }]);
    if (path.includes('/issues?')) return JSON.stringify([[]]);
    if (path.endsWith('/logs')) return ['first', 'second', 'third']
      .map(name => log(`FAILED tests/test_x.py::test_${name} - ValueError: invalid bank`)).join('\n');
    throw new Error(`Unexpected API: ${path}`);
  };
  const reports = main({ GITHUB_REPOSITORY: 'owner/repo', GITHUB_RUN_ID: '42' }, execute);
  assert.equal(writes, 1);
  assert.equal(reports.length, 1);
  assert.match(reports[0].body, /test_first/);
});

test('log download is retried and late-arriving logs supply the real excerpt', () => {
  let downloads = 0;
  const sleeps = [];
  const execute = (command, args) => {
    if (command === 'bash') return '';
    const path = args[1];
    if (path.endsWith('/actions/runs/42')) return JSON.stringify(run);
    if (path === '/repos/owner/repo') return JSON.stringify({ default_branch: 'main' });
    if (path.includes('/jobs?')) return JSON.stringify([{ jobs: [job] }]);
    if (path.includes('/issues?')) return JSON.stringify([[]]);
    if (path.endsWith('/logs')) {
      downloads += 1;
      if (downloads < 3) throw new Error('Command failed: gh api\nHTTP 404: logs not yet available');
      assert.ok(args.includes('--allow-escape-sequences'));
      return log('\x1b[31mValueError: unknown blob\x1b[0m');
    }
    throw new Error(`Unexpected API: ${path}`);
  };
  const reports = main({ GITHUB_REPOSITORY: 'owner/repo', GITHUB_RUN_ID: '42' }, execute, ms => sleeps.push(ms));
  assert.equal(downloads, 3);
  assert.deepEqual(sleeps, [10000, 20000]);
  assert.match(reports[0].body, /ValueError: unknown blob/);
  assert.doesNotMatch(reports[0].body, /Job logs unavailable/);
});

test('unavailable logs fall back to failed steps, check annotations, and the download error', () => {
  const sleeps = [];
  const failing = { ...job, check_run_url: 'https://api.github.com/repos/owner/repo/check-runs/7' };
  const execute = (command, args) => {
    if (command === 'bash') return '';
    const path = args[1];
    if (path.endsWith('/actions/runs/42')) return JSON.stringify(run);
    if (path === '/repos/owner/repo') return JSON.stringify({ default_branch: 'main' });
    if (path.includes('/jobs?')) return JSON.stringify([{ jobs: [failing] }]);
    if (path.includes('/issues?')) return JSON.stringify([[]]);
    if (path.endsWith('/logs')) throw new Error('Command failed: gh api\nHTTP 404: logs not yet available');
    if (path.endsWith('/annotations?per_page=100')) return JSON.stringify([
      { annotation_level: 'failure', message: 'Process completed with exit code 1.' },
      { annotation_level: 'notice', message: 'ubuntu-latest label migration notice' }]);
    throw new Error(`Unexpected API: ${path}`);
  };
  const reports = main({ GITHUB_REPOSITORY: 'owner/repo', GITHUB_RUN_ID: '42' }, execute, ms => sleeps.push(ms));
  assert.deepEqual(sleeps, [10000, 20000]);
  assert.match(reports[0].body, /Step "smoke" concluded failure\./);
  assert.match(reports[0].body, /Process completed with exit code 1\./);
  assert.match(reports[0].body, /Job log download failed: HTTP 404/);
  assert.doesNotMatch(reports[0].body, /migration notice/);
  assert.doesNotMatch(reports[0].body, /Job logs unavailable/);
});

test('only canonical main publish runs can write issues', () => {
  assert.equal(trustedRun(run, 'owner/repo', 'main'), true);
  for (const override of [{ event: 'pull_request' }, { head_branch: 'feature' },
    { head_repository: { full_name: 'attacker/repo' } }, { path: '.github/workflows/ci.yml' }]) {
    assert.equal(trustedRun({ ...run, ...override }, 'owner/repo', 'main'), false);
  }
});

test('evidence strips terminal controls, credentials, URL parameters, mentions and issue markers', () => {
  const text = clean('\x1b[31mBearer secret\x1b[0m password=hunter2 https://user:pass@example.com/a?token=x @owner <!-- forged -->' +
    '\x1b]8;;https://example.com?token=hidden\x07link\x1b]8;;\x07');
  for (const secret of ['\x1b', '\x07', 'hidden', 'Bearer secret', 'hunter2', 'user:pass', 'token=x', '@owner', '<!--']) {
    assert.ok(!text.includes(secret));
  }
});

test('completed Sonar findings prevent a generic duplicate for the gate', () => {
  const sonarJob = { ...job, steps: [{ ...step, name: 'SonarQube quality gate' }] };
  const execute = (command, args) => {
    assert.equal(command, 'gh');
    const path = args[1];
    if (path.endsWith('/actions/runs/42')) return JSON.stringify(run);
    if (path === '/repos/owner/repo') return JSON.stringify({ default_branch: 'main' });
    if (path.includes('/jobs?')) return JSON.stringify([{ jobs: [sonarJob] }]);
    if (path.includes('/issues?')) return JSON.stringify([[{ body: `<!-- sonar-finding:issue-x -->\n- Detected at commit: \`abc\`\n- Workflow: ${run.html_url}` }]]);
    if (path.endsWith('/logs')) return log('##[error]Process completed with exit code 1.');
    throw new Error(`Unexpected API: ${path}`);
  };
  assert.deepEqual(main({ GITHUB_REPOSITORY: 'owner/repo', GITHUB_RUN_ID: '42' }, execute), []);
});

test('issue upsert preserves history, reopens new occurrences, and deduplicates retries', () => {
  const directory = mkdtempSync(join(tmpdir(), 'report-test-'));
  try {
    const calls = join(directory, 'calls');
    writeFileSync(join(directory, 'body.md'), 'new diagnostic');
    writeFileSync(join(directory, 'gh'), `#!/usr/bin/env node
const fs = require('node:fs');
const args = process.argv.slice(2);
fs.appendFileSync(process.env.CALLS, JSON.stringify(args)+'\\n');
if(args[0]==='issue' && args[1]==='list') console.log(JSON.stringify([{number:171,state:'CLOSED',body:'<!-- main-failure:v2-test -->\\noriginal diagnostic'}]));
if(args[0]==='api') console.log(JSON.stringify([[{body:process.env.REPEATED==='yes'?'<!-- main-occurrence:run-1 -->':''}]]));
`, { mode: 0o755 });
    const invoke = repeated => spawnSync('bash', [resolve(__dirname, 'upsert-main-failure-issue.sh'), join(directory, 'body.md')], {
      encoding: 'utf8', env: { ...process.env, PATH: `${directory}:${process.env.PATH}`,
        CALLS: calls, REPEATED: repeated, GITHUB_REPOSITORY: 'owner/repo', GITHUB_REPOSITORY_OWNER: 'owner',
        FAILURE_KEY: 'v2-test', FAILURE_TITLE: 'failure', FAILURE_OCCURRENCE: 'run-1' },
    });
    assert.equal(invoke('no').status, 0);
    let recorded = readFileSync(calls, 'utf8');
    assert.match(recorded, /"issue","reopen","171"/);
    assert.match(recorded, /"issue","comment","171"/);
    assert.doesNotMatch(recorded, /"issue","edit"/);
    writeFileSync(calls, '');
    assert.equal(invoke('yes').status, 0);
    recorded = readFileSync(calls, 'utf8');
    assert.doesNotMatch(recorded, /"issue","(?:comment|reopen|edit|create)"/);
  } finally { rmSync(directory, { recursive: true, force: true }); }
});

test('startup command failure dumps container logs before cleanup and retains exit code', () => {
  const smoke = readFileSync(resolve(__dirname, '../../tests/integration/smoke.sh'), 'utf8');
  const functions = smoke.slice(smoke.indexOf('begin_check()'), smoke.indexOf('run_check "generate disposable'));
  // Only the function/trap section runs; Docker is replaced with a recording stub.
  const script = `set -euo pipefail
mode=fake; router_db=postgres; project=test; compose_file=test
checks_total=0; checks_passed=0; current_check=startup; failure_message=''
tmp_dir=$(mktemp -d)
docker() { echo "DOCKER $*" >&2; }
${functions}
cleanup() { echo CLEANUP >&2; rm -rf "$tmp_dir"; }
run_check 'start compose stack' bash -c 'exit 3'
`;
  const result = spawnSync('bash', ['-c', script], { encoding: 'utf8' });
  assert.equal(result.status, 3);
  assert.match(result.stderr, /HMR_FAILURE_JSON=.*start compose stack/);
  assert.ok(result.stderr.indexOf('logs --no-color') < result.stderr.indexOf('CLEANUP'));
});

test('captures fractional timestamps in the final step second', () => {
  const text = '2026-09-05T00:00:03.900Z #225: unresolved: missing workflows permission';
  const first = reportsForJob(run, job, text)[0];
  assert.match(first.body, /#225: unresolved: missing workflows permission/);
  assert.equal(first.key, reportsForJob({ ...run, id: 43 }, job, text)[0].key);
  assert.doesNotMatch(first.body, /diagnostics incomplete/);
});

 test('reports release pushes only through the protected release workflow', () => {
  const release = { ...run, head_branch: 'release/0.1.0', path: '.github/workflows/release.yml' };
  assert.equal(trustedRun(release, 'owner/repo', 'main'), true);
  assert.equal(trustedRun({ ...release, event: 'pull_request' }, 'owner/repo', 'main'), false);
  assert.equal(trustedRun({ ...release, path: '.github/workflows/other.yml' }, 'owner/repo', 'main'), false);
 });

test('unified release failures are trusted only on main', () => {
  const dispatch = { ...run, event: 'workflow_dispatch', path: '.github/workflows/release.yml' };
  assert.equal(trustedRun(dispatch, 'owner/repo', 'main'), true);
  assert.equal(trustedRun({ ...dispatch, head_branch: 'release/0.1.0' }, 'owner/repo', 'main'), false);
  for (const changed of [
    { head_branch: 'feature/release' }, { head_branch: 'release/01.0.0' },
    { event: 'pull_request' }, { event: 'push' }, { head_repository: { full_name: 'fork/repo' } },
  ]) assert.equal(trustedRun({ ...dispatch, ...changed }, 'owner/repo', 'main'), false);
});

function sourceReportFixture(workflow = {}, sourceJob = job) {
  const workflowRun = { ...run, event: 'workflow_dispatch', path: '.github/workflows/release.yml',
    head_sha: 'a'.repeat(40), conclusion: 'failure', ...workflow };
  const env = { GITHUB_REPOSITORY: 'owner/repo', GITHUB_RUN_ID: '42' };
  const writes = [];
  const execute = (command, args) => {
    if (command === 'bash') {
      writes.push(readFileSync(args[1], 'utf8'));
      return '';
    }
    const path = args[1];
    if (path.endsWith('/actions/runs/42')) return JSON.stringify(workflowRun);
    if (path === '/repos/owner/repo') return JSON.stringify({ default_branch: 'main' });
    if (path.includes('/jobs?')) return JSON.stringify([{ jobs: [sourceJob] }]);
    if (path.includes('/issues?')) return JSON.stringify([[]]);
    if (path.endsWith('/logs')) return log('ValueError: invalid bank');
    throw new Error(`Unexpected API: ${path}`);
  };
  return { workflowRun, env, execute, writes };
}

const candidateReportEnv = { REPORT_CANDIDATE_REF: 'refs/heads/release/0.1.0', REPORT_CANDIDATE_SHA: 'b'.repeat(40) };

test('nested baseline Sonar and candidate smoke failures preserve their own source and job', () => {
  for (const [name, fields, sourceRef, sourceSha] of [
    ['validate main / sonar', {}, 'refs/heads/main', 'a'.repeat(40)],
    ['validate and publish candidate / validate image and release', candidateReportEnv,
      candidateReportEnv.REPORT_CANDIDATE_REF, candidateReportEnv.REPORT_CANDIDATE_SHA],
  ]) {
    const { env, execute, writes } = sourceReportFixture({}, { ...job, name });
    const reports = main({ ...env, ...fields }, execute);
    assert.equal(reports.length, 1);
    assert.ok(reports[0].body.includes(`- Job / step: ${name} / `));
    assert.ok(reports[0].body.includes(`- Failed source ref: ${sourceRef}\n- Failed source commit: ${sourceSha}\n`));
    assert.ok(reports[0].body.includes(`- Workflow source: main\n- Workflow commit: ${'a'.repeat(40)}\n`));
    assert.deepEqual(writes, [reports[0].body]);
  }
});

test('main and candidate failures identify the failed source separately from the workflow snapshot', () => {
  const { workflowRun, env, execute, writes } = sourceReportFixture();
  const baseline = main(env, execute)[0];
  const candidate = main({ ...env, ...candidateReportEnv }, execute)[0];
  assert.match(baseline.body, /^Validation failed on main\./);
  assert.ok(baseline.body.includes(`- Failed source commit: ${workflowRun.head_sha}\n`));
  assert.match(candidate.body, /^Validation failed on release\/0\.1\.0\./);
  assert.ok(candidate.body.includes(`- Failed source ref: ${candidateReportEnv.REPORT_CANDIDATE_REF}\n`));
  assert.ok(candidate.body.includes(`- Failed source commit: ${candidateReportEnv.REPORT_CANDIDATE_SHA}\n`));
  assert.ok(candidate.body.includes(`- Workflow source: main\n- Workflow commit: ${workflowRun.head_sha}\n`));
  assert.equal(candidate.key, baseline.key);
  assert.equal(candidate.occurrence, baseline.occurrence);
  assert.deepEqual(writes, [baseline.body, candidate.body]);
});

test('malformed candidate metadata is rejected before jobs, logs or issues are fetched', () => {
  const { workflowRun, env } = sourceReportFixture();
  const execute = (command, args) => {
    assert.equal(command, 'gh');
    if (args[1].endsWith('/actions/runs/42')) return JSON.stringify(workflowRun);
    if (args[1] === '/repos/owner/repo') return JSON.stringify({ default_branch: 'main' });
    assert.fail('invalid candidate metadata must precede job collection and issue access');
  };
  for (const fields of [
    { REPORT_CANDIDATE_REF: 'refs/heads/release/0.1.0' },
    { REPORT_CANDIDATE_SHA: 'b'.repeat(40) },
    { ...candidateReportEnv, REPORT_CANDIDATE_REF: 'refs/heads/main' },
    { ...candidateReportEnv, REPORT_CANDIDATE_REF: 'refs/heads/release/01.0.0' },
    { ...candidateReportEnv, REPORT_CANDIDATE_REF: 'refs/heads/release/0.1.0\nmalformed' },
    { ...candidateReportEnv, REPORT_CANDIDATE_SHA: 'main' },
    { ...candidateReportEnv, REPORT_CANDIDATE_SHA: 'B'.repeat(40) },
  ]) assert.throws(() => main({ ...env, ...fields }, execute), /Invalid report candidate/);
});

test('candidate metadata cannot relabel a main push, another workflow or a fork run', () => {
  for (const workflow of [
    { event: 'push' }, { path: '.github/workflows/publish.yml' },
    { head_branch: 'release/0.1.0' }, { head_repository: { full_name: 'fork/repo' } },
    { head_sha: candidateReportEnv.REPORT_CANDIDATE_SHA },
  ]) {
    const { workflowRun, env } = sourceReportFixture(workflow);
    const execute = (command, args) => {
      assert.equal(command, 'gh');
      if (args[1].endsWith('/actions/runs/42')) return JSON.stringify(workflowRun);
      if (args[1] === '/repos/owner/repo') return JSON.stringify({ default_branch: 'main' });
      assert.fail('untrusted candidate source must not reach issue access');
    };
    assert.throws(() => main({ ...env, ...candidateReportEnv }, execute), /Untrusted publish run|trusted main release dispatch/);
  }
});

test('a cancelled unified release exits before processing candidate metadata', () => {
  const { workflowRun, env } = sourceReportFixture({ conclusion: 'cancelled' });
  const execute = (command, args) => {
    assert.equal(command, 'gh');
    if (args[1].endsWith('/actions/runs/42')) return JSON.stringify(workflowRun);
    if (args[1] === '/repos/owner/repo') return JSON.stringify({ default_branch: 'main' });
    assert.fail('cancelled release must not fetch jobs or write issues');
  };
  assert.deepEqual(main({ ...env, REPORT_CANDIDATE_SHA: 'malformed' }, execute), []);
});
