#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { catalogue, manifest, validateConfig, LabError } from './labs.js';
import { openRun, configFromInputs } from './lab/run.js';
import { record as recordApproval } from './lab/approval.js';
import { applyAgentInputs, fillActorSecret } from './lab/console.js';
import { exportEvidence } from './lab/evidence.js';
import { status as machineStatus, line } from './lab/machine.js';
import { runFlow, flows, contextFor } from './lab/context.js';
import { doctor, saveDoctor } from './lab/doctor.js';
import { LabAws } from './lab/aws.js';
import { runVerifier, signoff } from './lab/signoff.js';
import { lockedExport, verifyLocked } from './lab/object-lock.js';
import { pinnedRelease } from './lab/person-only.js';
import { guide } from './lab/guide.js';
const commands = {
  catalog: [], validate: ['config'],
  guide: ['state-root', 'run-id'],
  doctor: ['config', 'roster', 'account', 'region', 'profile', 'state-root', 'no-egress-check'],
  status: ['run-id', 'state-root', 'observe'],
  up: ['config', 'account', 'region', 'profile', 'state-root', 'run-id', 'once', 'link-template', 'field', 'domain', 'cases-done', 'owner-keys', 'until'],
  down: ['run-id', 'state-root', 'once'],
  approve: ['run-id', 'state-root', 'choice'],
  'fill-secret': ['run-id', 'state-root', 'into', 'secret', 'selector'],
  evidence: ['run-id', 'state-root', 'object-lock'],
  verify: ['run-id', 'state-root', 'export-dir', 'seed', 's3'],
  signoff: ['run-id', 'state-root', 'export-dir', 'decision', 'by', 'statement-stdin', 'exception'],
};
const flags = new Set(['observe', 'once', 'cases-done', 'no-egress-check', 'statement-stdin', 'object-lock', 's3']);
const repeatable = new Set(['field', 'exception']);
function parse(argv) {
  const command = argv.shift();
  if (!command || command === '--help') return { command: 'help', options: {} };
  if (!Object.hasOwn(commands, command)) throw new LabError('UNKNOWN_COMMAND', 'Command is not implemented. Use --help.');
  const options = {};
  if (command === 'up' && argv.length && !argv[0].startsWith('--')) options.lab = argv.shift();
  if (command === 'approve' && argv.length && !argv[0].startsWith('--')) options.digest = argv.shift();
  if (command === 'guide' && argv.length && !argv[0].startsWith('--')) options.lab = argv.shift();
  while (argv.length) {
    const flag = argv.shift();
    if (!flag.startsWith('--') || !commands[command].includes(flag.slice(2)) || (Object.hasOwn(options, flag.slice(2)) && !repeatable.has(flag.slice(2)))) {
      throw new LabError('INVALID_OPTION', 'Unknown or duplicate command option.');
    }
    const key = flag.slice(2);
    if (flags.has(key)) options[key] = true;
    else {
      const value = argv.shift();
      if (!value || value.startsWith('--')) throw new LabError('MISSING_OPTION_VALUE', 'Option requires a value.');
      if (repeatable.has(key)) (options[key] ??= []).push(value); else options[key] = value;
    }
  }
  return { command, options };
}
try {
  const { command, options } = parse(process.argv.slice(2));
  let result;
  if (command === 'help') result = { commands, minimum_physical_yubikeys_per_lab: 2,
    usage: ['labs guide lab-001', 'labs doctor --config <evaluation.json> --roster <roster.json>', 'labs verify --seed <words the buyer chose>', 'labs signoff --decision accept|accept_with_exceptions|reject --by <name> --statement-stdin [--exception <name>=<reason>]', 'labs up lab-001 --config <evaluation.json> [--account <id>] [--region <r>] [--profile <p>]', 'labs status', 'labs down', 'labs approve <digest> [--choice <option>]', 'labs fill-secret --into <ROLE window> --secret <ROLE>:initial|password --selector <#id>'],
    credentials: 'Standard AWS credential chain only (AWS_PROFILE/SSO or AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY/AWS_SESSION_TOKEN). No credential prompts or inputs.',
    prerequisites: 'Every lab requires at least two compatible physical YubiKeys and an existing buyer-managed Marketplace subscription.',
    automation: 'Agent performs operations; humans touch their own YubiKeys when prompted.',
    status: 'labs up, status and down deploy, report and remove one evaluation; labs status shows where a run stands.' };
  else if (command === 'doctor') {
    // Read-only prerequisites check. labs up refuses to write to AWS without a passing result for the same config.
    if (!options.config) throw new LabError('CONFIG_REQUIRED', 'Usage: labs doctor --config <evaluation.json> --roster <roster.json>');
    const config = configFromInputs({ config: JSON.parse(fs.readFileSync(options.config, 'utf8')), account: options.account, region: options.region, profile: options.profile });
    validateConfig(config);
    const roster = options.roster ? JSON.parse(fs.readFileSync(options.roster, 'utf8')) : undefined;
    // The egress address comes from AWS's own checkip endpoint; nothing about the buyer is sent.
    const fetchIp = options['no-egress-check'] ? undefined : async () => (await (await fetch('https://checkip.amazonaws.com', { signal: AbortSignal.timeout(5000) })).text()).trim();
    const r = await doctor({ config, roster, aws: new LabAws({ account_id: config.aws.account_id, region: config.aws.region, profile: config.aws.profile }), fetchIp });
    const file = saveDoctor(path.resolve(options['state-root'] ?? '.runs'), r);
    result = { result: r.result, failed: r.failed, digest: r.digest, expires_at: r.expires_at, saved: path.relative(process.cwd(), file).startsWith('..') ? file : path.relative(process.cwd(), file), minimum_physical_yubikeys: 2, prerequisite: r.prerequisite,
      next: r.result === 'pass' ? 'labs up lab-001 --config <same evaluation.json>' : 'Fix each failed check (see fix) and run labs doctor again.', checks: r.checks };
    process.exitCode = r.result === 'pass' ? 0 : 2;
  }
  else if (command === 'guide') {
    // the buyer's agent starts here. Read-only; refuses an edited LAB.md or scenario.
    result = guide({ lab: options.lab ?? 'lab-001', stateRoot: path.resolve(options['state-root'] ?? '.runs'), runId: options['run-id'] });
  }
  else if (command === 'verify' || command === 'signoff') {
    // the independent verifier over an export, then the buyer's own decision on the results.
    const exportDir = options['export-dir'] ? path.resolve(options['export-dir'])
      : path.join(openRun(path.resolve(options['state-root'] ?? '.runs'), { runId: options['run-id'] }).dir, 'export');
    if (command === 'verify' && options.s3) {
      // Re-reads the Object Lock copy (read-only) and compares it with the receipt.
      const store = openRun(path.resolve(options['state-root'] ?? '.runs'), { runId: options['run-id'] });
      result = await verifyLocked(contextFor(store)); process.exitCode = result.result === 'pass' ? 0 : 2;
    }
    else if (command === 'verify') { result = runVerifier(exportDir, { seed: options.seed }); process.exitCode = result.result === 'pass' ? 0 : 2; }
    else {
      // Only after the named person stated their decision in chat; their words come on stdin, verbatim.
      if (!options['statement-stdin']) throw new LabError('STATEMENT_REQUIRED', 'Pass the person\'s own words with --statement-stdin.');
      const exceptions = Object.fromEntries((options.exception ?? []).map(e => { const i = e.indexOf('='); if (i < 1) throw new LabError('INVALID_EXCEPTION', 'Use --exception <case or check>=<reason>.'); return [e.slice(0, i), e.slice(i + 1)]; }));
      result = signoff(exportDir, { decision: options.decision, by: options.by, statement: fs.readFileSync(0, 'utf8').trim(), exceptions });
    }
  }
  else if (command === 'evidence') {
    // Read-only: copies audit, stack, agent and CloudTrail records into the run's local export before teardown.
    const store = openRun(path.resolve(options['state-root'] ?? '.runs'), { runId: options['run-id'] });
    if (!options['object-lock']) result = await exportEvidence(contextFor(store));
    else {
      // Optional copy to the buyer's own Object Lock bucket, under its own approval. It copies the
      // existing export as it is (with VERIFY, SPOT-CHECK and SIGNOFF when present), so the approved file list holds.
      const ctx = contextFor(store);
      if (!fs.existsSync(path.join(store.dir, 'export', 'evidence', 'INDEX.json'))) await exportEvidence(ctx);
      const outcome = await lockedExport(ctx);
      result = { ...outcome, line: line(outcome) };
    }
  }
  else if (command === 'fill-secret') {
    // Fills a generated evaluation-actor password (OS secret store) into one password input the agent observed.
    const store = openRun(path.resolve(options['state-root'] ?? '.runs'), { runId: options['run-id'] });
    result = await fillActorSecret(contextFor(store), { into: options.into, secret: options.secret, selector: options.selector });
  }
  else if (command === 'approve') {
    // Run only after the person said yes in chat to the presented review.
    const store = openRun(path.resolve(options['state-root'] ?? '.runs'), { runId: options['run-id'] });
    if (!/^[a-f0-9]{64}$/.test(options.digest ?? '')) throw new LabError('DIGEST_REQUIRED', 'Usage: labs approve <digest> [--choice <option>]');
    result = { approved: options.digest, ...recordApproval(store, options.digest, { choice: options.choice }), next: 'Run labs up or labs down again.' };
  }
  else if (command === 'up' || command === 'down' || command === 'status') {
    const stateRoot = path.resolve(options['state-root'] ?? '.runs');
    const config = command === 'up' && options.config ? configFromInputs({ config: JSON.parse(fs.readFileSync(options.config, 'utf8')),
      account: options.account, region: options.region, profile: options.profile }) : undefined;
    const store = openRun(stateRoot, { runId: options['run-id'], config, lab: command === 'up' ? (options.lab ?? 'lab-001') : undefined });
    if (command === 'status') result = await machineStatus(contextFor(store, { observe: options.observe }), flows());
    else {
      // The account link's CloudFormation template, as the Security Admin downloaded it from the console. It holds no secret.
      const linkTemplate = options['link-template'] ? fs.readFileSync(path.resolve(options['link-template']), 'utf8') : undefined;
      // Non-secret inputs the agent observed with the MCP console tools.
      if (command === 'up') applyAgentInputs(store, { fields: options.field, domain: options.domain, casesDone: options['cases-done'] === true, ownerKeys: options['owner-keys'] });
      if (options.until !== undefined && !flows().up.some(s => s.name === options.until)) throw new LabError('UNKNOWN_STEP', 'Use an up step name with --until.');
      const outcome = await runFlow(store, command, { once: options.once === true, until: options.until, ctx: contextFor(store, { linkTemplate }) });
      result = { ...outcome, line: line(outcome) };
    }
  }
  else if (command === 'catalog') result = catalogue();
  else if (command === 'validate') {
    manifest();
    if (options.config) validateConfig(JSON.parse(fs.readFileSync(options.config, 'utf8')));
    result = { result: 'passed', scope: 'schema_and_declared_inputs_only', minimum_physical_yubikeys: 2 };
  }
  process.stdout.write(JSON.stringify(result, null, 2) + '\n');
} catch (e) {
  // Generic IO errors can contain local paths or tool diagnostics; do not echo them.
  process.stdout.write(JSON.stringify({ error: { code: e instanceof LabError ? e.code : 'LOCAL_OPERATION_FAILED',
    message: e instanceof LabError ? e.message : 'Local operation failed. Check input JSON, state permissions and installed dependencies.' } }) + '\n');
  process.exitCode = 1;
}
// A CDP connection to an actor's long-lived Chrome keeps the event loop alive;
// the window is a separate process and stays open. Flush, then exit.
await new Promise(resolve => process.stdout.write('', resolve));
process.exit(process.exitCode ?? 0);
