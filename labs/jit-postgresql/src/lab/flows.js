// Ordered step lists for `labs up` and `labs down`.
// Steps not implemented yet stop explicitly instead of improvising.
import { stopped } from './machine.js';
import { downSteps as downImpl } from './down.js';
import { upSteps as upBase } from './up.js';
import { consoleSteps } from './console.js';
const upImpl = { ...upBase, ...consoleSteps };

export const UP_STEP_NAMES = ['preflight', 'baseline', 'plan', 'approval', 'control', 'sweeper', 'sweeper_verified', 'workload',
  'bound', 'setup', 'unlocked', 'domain', 'link_plan', 'link_approval', 'link_stack', 'pg_create', 'cases', 'report'];
export const DOWN_STEP_NAMES = ['lease', 'export', 'browsers', 'inventory', 'pg_delete', 'link_delete', 'workload_delete', 'retained', 'verify_absent',
  'sweeper_delete', 'residue_diff', 'control_decision', 'control_remove', 'baseline_diff', 'receipt'];

const placeholder = name => ({ name, act: async () => stopped('STEP_NOT_IMPLEMENTED', `Step ${name} is not implemented in this build.`) });

export function upSteps(overrides = {}) { return UP_STEP_NAMES.map(n => overrides[n] ?? upImpl[n] ?? placeholder(n)); }
export function downSteps(overrides = {}) { return DOWN_STEP_NAMES.map(n => overrides[n] ?? downImpl[n] ?? placeholder(n)); }
