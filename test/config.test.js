import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const wrangler = JSON.parse(readFileSync(new URL('../wrangler.jsonc', import.meta.url), 'utf8').replace(/^\s*\/\/.*$/gm, ''));

test('the Wrangler config holds nothing tied to one Cloudflare account or Slack app, so the deploy button works in any account', () => {
  assert.equal(wrangler.account_id, undefined);
  assert.equal(wrangler.vars, undefined);
  assert.deepEqual(wrangler.kv_namespaces.map((kv) => kv.binding), ['TOKENS']);
});

test('deploys keep values added in the Cloudflare dashboard', () => {
  assert.equal(wrangler.keep_vars, true);
});
