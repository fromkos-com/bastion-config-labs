#!/usr/bin/env node
// Runs before `npm run labs` and `npm run mcp`: names the
// one install command instead of failing with ERR_MODULE_NOT_FOUND.
// Every lab requires at least two physical YubiKeys compatible with Bastion.
import fs from 'node:fs';
const pkg = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
const missing = Object.keys(pkg.dependencies ?? {}).filter(d => !fs.existsSync(new URL(`../node_modules/${d}/package.json`, import.meta.url)));
if (missing.length) {
  process.stderr.write(JSON.stringify({ error: { code: 'DEPENDENCIES_NOT_INSTALLED', message: `Install the runtime dependencies first: npm ci --ignore-scripts --omit=dev (missing: ${missing.join(', ')}).` } }) + '\n');
  process.exit(3);
}
