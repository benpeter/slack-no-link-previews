import { test } from 'node:test';
import assert from 'node:assert/strict';
import { open, seal } from '../src/tokens.js';

const key = Buffer.alloc(32, 7).toString('base64');
const otherKey = Buffer.alloc(32, 8).toString('base64');

test('seal and open round-trip a token', async () => {
  const sealed = await seal(key, 'xoxp-1');
  assert.equal(sealed.includes('xoxp-1'), false);
  assert.equal(await open(key, sealed), 'xoxp-1');
});

test('seal uses a fresh IV each time', async () => {
  assert.notEqual(await seal(key, 'xoxp-1'), await seal(key, 'xoxp-1'));
});

test('open rejects a token sealed with another key', async () => {
  const sealed = await seal(key, 'xoxp-1');
  await assert.rejects(open(otherKey, sealed));
});
