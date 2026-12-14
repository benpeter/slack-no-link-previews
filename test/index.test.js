import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import worker from '../src/index.js';
import { open, seal } from '../src/tokens.js';
import manifest from '../manifest.json' with { type: 'json' };

const key = Buffer.alloc(32, 7).toString('base64');
const blocks = [{ type: 'rich_text', elements: [] }];
const webPreview = { id: 1, from_url: 'https://example.com/', original_url: 'https://example.com/' };

function fakeKv() {
  const data = new Map();
  return {
    data,
    async get(k) { return data.has(k) ? data.get(k) : null; },
    async put(k, v) { data.set(k, v); },
    async delete(k) { data.delete(k); },
  };
}

const makeEnv = () => ({
  SLACK_CLIENT_ID: 'cid',
  SLACK_CLIENT_SECRET: 'csecret',
  SLACK_SIGNING_SECRET: 'ssecret',
  TOKEN_KEY: key,
  TOKENS: fakeKv(),
});

function makeCtx() {
  const pending = [];
  return { waitUntil(p) { pending.push(p); }, done: () => Promise.all(pending) };
}

function mockFetch(t, responses = {}) {
  const calls = [];
  t.mock.method(globalThis, 'fetch', async (url, init) => {
    calls.push({ url: String(url), init });
    const response = responses[String(url)];
    return Response.json(typeof response === 'function' ? response(init) : response ?? { ok: true });
  });
  return calls;
}

const bearer = (init) => new Headers(init.headers).get('authorization');

async function storeTokens(env, user, tokens) {
  const sealed = {};
  for (const [team, token] of Object.entries(tokens)) sealed[team] = await seal(key, token);
  await env.TOKENS.put(`user:${user}`, JSON.stringify(sealed));
}

async function storedTokens(env, user) {
  const raw = await env.TOKENS.get(`user:${user}`);
  if (!raw) return null;
  const tokens = {};
  for (const [team, sealed] of Object.entries(JSON.parse(raw))) tokens[team] = await open(key, sealed);
  return tokens;
}

const sign = (secret, ts, body) => `v0=${createHmac('sha256', secret).update(`v0:${ts}:${body}`).digest('hex')}`;

function slackRequest(body, secret = 'ssecret') {
  const raw = JSON.stringify(body);
  const ts = String(Math.floor(Date.now() / 1000));
  return new Request('https://app.example/slack/events', {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-slack-request-timestamp': ts, 'x-slack-signature': sign(secret, ts, raw) },
    body: raw,
  });
}

const previewEvent = {
  type: 'event_callback',
  team_id: 'T1',
  authorizations: [{ team_id: 'T1', user_id: 'U1', is_bot: false }],
  event: {
    type: 'message',
    subtype: 'message_changed',
    channel: 'C1',
    message: { type: 'message', user: 'U1', ts: '1.000100', blocks, attachments: [webPreview] },
  },
};

test('answers the Slack URL verification challenge', async (t) => {
  const calls = mockFetch(t);
  const res = await worker.fetch(slackRequest({ type: 'url_verification', challenge: 'abc' }), makeEnv(), makeCtx());
  assert.equal(res.status, 200);
  assert.equal(await res.text(), 'abc');
  assert.equal(calls.length, 0);
});

test('once the signing secret is set, an unsigned URL verification is rejected', async (t) => {
  const calls = mockFetch(t);
  const res = await worker.fetch(slackRequest({ type: 'url_verification', challenge: 'abc' }, 'wrong'), makeEnv(), makeCtx());
  assert.equal(res.status, 401);
  assert.equal(calls.length, 0);
});

test('rejects an event with a bad signature', async (t) => {
  const calls = mockFetch(t);
  const ctx = makeCtx();
  const res = await worker.fetch(slackRequest(previewEvent, 'wrong'), makeEnv(), ctx);
  await ctx.done();
  assert.equal(res.status, 401);
  assert.equal(calls.length, 0);
});

test('removes the preview with the user\'s token for the workspace the event came from', async (t) => {
  const calls = mockFetch(t);
  const env = makeEnv();
  await storeTokens(env, 'U1', { T1: 'xoxp-t1', T2: 'xoxp-t2' });
  const ctx = makeCtx();
  const event = { ...previewEvent, team_id: 'T2', authorizations: [{ team_id: 'T2', user_id: 'U1', is_bot: false }] };
  const res = await worker.fetch(slackRequest(event), env, ctx);
  await ctx.done();
  assert.equal(res.status, 200);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, 'https://slack.com/api/chat.update');
  assert.equal(calls[0].init.method, 'POST');
  assert.equal(bearer(calls[0].init), 'Bearer xoxp-t2');
  assert.deepEqual(JSON.parse(calls[0].init.body), { channel: 'C1', ts: '1.000100', blocks, attachments: [] });
});

test('tries the user\'s token for another workspace when the first cannot reach the channel', async (t) => {
  const calls = mockFetch(t, {
    'https://slack.com/api/chat.update': (init) => (bearer(init) === 'Bearer xoxp-t1' ? { ok: false, error: 'channel_not_found' } : { ok: true }),
  });
  const env = makeEnv();
  await storeTokens(env, 'U1', { T1: 'xoxp-t1', T2: 'xoxp-t2' });
  const ctx = makeCtx();
  await worker.fetch(slackRequest(previewEvent), env, ctx);
  await ctx.done();
  assert.equal(calls.length, 2);
  assert.equal(bearer(calls[0].init), 'Bearer xoxp-t1');
  assert.equal(bearer(calls[1].init), 'Bearer xoxp-t2');
  assert.deepEqual(await storedTokens(env, 'U1'), { T1: 'xoxp-t1', T2: 'xoxp-t2' });
});

test('does nothing for a user who has not installed the app', async (t) => {
  const calls = mockFetch(t);
  const ctx = makeCtx();
  const res = await worker.fetch(slackRequest(previewEvent), makeEnv(), ctx);
  await ctx.done();
  assert.equal(res.status, 200);
  assert.equal(calls.length, 0);
});

test('forgets a token that Slack reports as revoked', async (t) => {
  mockFetch(t, { 'https://slack.com/api/chat.update': { ok: false, error: 'token_revoked' } });
  const env = makeEnv();
  await storeTokens(env, 'U1', { T1: 'xoxp-t1' });
  const ctx = makeCtx();
  await worker.fetch(slackRequest(previewEvent), env, ctx);
  await ctx.done();
  assert.equal(await env.TOKENS.get('user:U1'), null);
});

test('keeps the user\'s other tokens when one is revoked', async (t) => {
  mockFetch(t, {
    'https://slack.com/api/chat.update': (init) => (bearer(init) === 'Bearer xoxp-t1' ? { ok: false, error: 'token_revoked' } : { ok: true }),
  });
  const env = makeEnv();
  await storeTokens(env, 'U1', { T1: 'xoxp-t1', T2: 'xoxp-t2' });
  const ctx = makeCtx();
  await worker.fetch(slackRequest(previewEvent), env, ctx);
  await ctx.done();
  assert.deepEqual(await storedTokens(env, 'U1'), { T2: 'xoxp-t2' });
});

test('forgets the tokens Slack lists in a tokens_revoked event for that workspace', async (t) => {
  const calls = mockFetch(t);
  const env = makeEnv();
  await storeTokens(env, 'U1', { T1: 'xoxp-a', T2: 'xoxp-b' });
  await storeTokens(env, 'U2', { T1: 'xoxp-c' });
  const ctx = makeCtx();
  const event = { type: 'event_callback', team_id: 'T1', event: { type: 'tokens_revoked', tokens: { oauth: ['U1', 'U2'], bot: [] } } };
  const res = await worker.fetch(slackRequest(event), env, ctx);
  await ctx.done();
  assert.equal(res.status, 200);
  assert.equal(calls.length, 0);
  assert.deepEqual(await storedTokens(env, 'U1'), { T2: 'xoxp-b' });
  assert.equal(await env.TOKENS.get('user:U2'), null);
});

test('install redirects to Slack asking only for the user scopes', async (t) => {
  const calls = mockFetch(t);
  const res = await worker.fetch(new Request('https://app.example/install'), makeEnv(), makeCtx());
  assert.equal(res.status, 302);
  const location = new URL(res.headers.get('location'));
  assert.equal(location.origin + location.pathname, 'https://slack.com/oauth/v2/authorize');
  assert.equal(location.searchParams.get('client_id'), 'cid');
  assert.equal(location.searchParams.get('user_scope'), 'chat:write,channels:history,groups:history,im:history,mpim:history');
  assert.equal(location.searchParams.has('scope'), false);
  assert.equal(location.searchParams.get('redirect_uri'), 'https://app.example/oauth/callback');
  const cookie = res.headers.get('set-cookie');
  assert.match(cookie, new RegExp(`^state=${location.searchParams.get('state')};`));
  assert.match(cookie, /HttpOnly/);
  assert.match(cookie, /Secure/);
  assert.equal(calls.length, 0);
});

test('the OAuth callback stores the user token sealed, for the workspace it was installed in', async (t) => {
  const calls = mockFetch(t, {
    'https://slack.com/api/oauth.v2.access': {
      ok: true,
      team: { id: 'T1' },
      authed_user: { id: 'U1', scope: 'chat:write,channels:history', access_token: 'xoxp-u1', token_type: 'user' },
    },
  });
  const env = makeEnv();
  const req = new Request('https://app.example/oauth/callback?code=c1&state=s1', { headers: { cookie: 'state=s1' } });
  const res = await worker.fetch(req, env, makeCtx());
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('referrer-policy'), 'no-referrer');
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, 'https://slack.com/api/oauth.v2.access');
  assert.equal(new Headers(calls[0].init.headers).get('authorization'), `Basic ${btoa('cid:csecret')}`);
  const form = new URLSearchParams(calls[0].init.body);
  assert.equal(form.get('code'), 'c1');
  assert.equal(form.get('redirect_uri'), 'https://app.example/oauth/callback');
  const stored = await env.TOKENS.get('user:U1');
  assert.equal(stored.includes('xoxp-u1'), false);
  assert.deepEqual(await storedTokens(env, 'U1'), { T1: 'xoxp-u1' });
});

test('installing in a second workspace keeps the token for the first', async (t) => {
  mockFetch(t, {
    'https://slack.com/api/oauth.v2.access': {
      ok: true,
      team: { id: 'T2' },
      authed_user: { id: 'U1', scope: 'chat:write', access_token: 'xoxp-t2', token_type: 'user' },
    },
  });
  const env = makeEnv();
  await storeTokens(env, 'U1', { T1: 'xoxp-t1' });
  const req = new Request('https://app.example/oauth/callback?code=c1&state=s1', { headers: { cookie: 'state=s1' } });
  const res = await worker.fetch(req, env, makeCtx());
  assert.equal(res.status, 200);
  assert.deepEqual(await storedTokens(env, 'U1'), { T1: 'xoxp-t1', T2: 'xoxp-t2' });
});

test('the OAuth callback rejects a state that does not match the cookie', async (t) => {
  const calls = mockFetch(t);
  const env = makeEnv();
  const req = new Request('https://app.example/oauth/callback?code=c1&state=s1', { headers: { cookie: 'state=other' } });
  const res = await worker.fetch(req, env, makeCtx());
  assert.equal(res.status, 400);
  assert.equal(calls.length, 0);
  assert.equal(env.TOKENS.data.size, 0);
});

test('the OAuth callback stores nothing when Slack refuses the code', async (t) => {
  mockFetch(t, { 'https://slack.com/api/oauth.v2.access': { ok: false, error: 'invalid_code' } });
  const env = makeEnv();
  const req = new Request('https://app.example/oauth/callback?code=c1&state=s1', { headers: { cookie: 'state=s1' } });
  const res = await worker.fetch(req, env, makeCtx());
  assert.equal(res.status, 400);
  assert.equal(env.TOKENS.data.size, 0);
});

test('the home page links to the install flow', async (t) => {
  mockFetch(t);
  const res = await worker.fetch(new Request('https://app.example/'), makeEnv(), makeCtx());
  assert.equal(res.status, 200);
  assert.match(res.headers.get('content-type'), /text\/html/);
  assert.equal(res.headers.get('referrer-policy'), 'no-referrer');
  assert.match(await res.text(), /href="\/install"/);
});

test('unknown paths are not found', async (t) => {
  mockFetch(t);
  const res = await worker.fetch(new Request('https://app.example/nope'), makeEnv(), makeCtx());
  assert.equal(res.status, 404);
});

const unsignedRequest = (body) => new Request('https://app.example/slack/events', {
  method: 'POST',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify(body),
});

function setupLink(html) {
  const href = html.match(/href="(https:\/\/api\.slack\.com\/apps\?[^"]*)"/)?.[1];
  assert.ok(href, 'links to creating the Slack app');
  return new URL(href.replaceAll('&amp;', '&'));
}

test('until the secrets are set, the home page links to creating the Slack app with this Worker\'s URLs', async (t) => {
  mockFetch(t);
  const res = await worker.fetch(new Request('https://my-copy.example.workers.dev/'), { TOKENS: fakeKv() }, makeCtx());
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('referrer-policy'), 'no-referrer');
  const html = await res.text();
  assert.doesNotMatch(html, /href="\/install"/);
  const link = setupLink(html);
  assert.equal(link.searchParams.get('new_app'), '1');
  const expected = structuredClone(manifest);
  expected.oauth_config.redirect_urls = ['https://my-copy.example.workers.dev/oauth/callback'];
  expected.settings.event_subscriptions.request_url = 'https://my-copy.example.workers.dev/slack/events';
  assert.deepEqual(JSON.parse(link.searchParams.get('manifest_json')), expected);
});

test('the setup page marks the secrets already set and offers a fresh TOKEN_KEY', async (t) => {
  mockFetch(t);
  const env = { SLACK_CLIENT_ID: 'cid', SLACK_SIGNING_SECRET: 'ssecret', TOKENS: fakeKv() };
  const first = await (await worker.fetch(new Request('https://app.example/'), env, makeCtx())).text();
  const second = await (await worker.fetch(new Request('https://app.example/'), env, makeCtx())).text();
  assert.match(first, /<code>SLACK_CLIENT_ID<\/code>[^<]*✓/);
  assert.match(first, /<code>SLACK_SIGNING_SECRET<\/code>[^<]*✓/);
  assert.doesNotMatch(first, /<code>SLACK_CLIENT_SECRET<\/code>[^<]*✓/);
  assert.doesNotMatch(first, /<code>TOKEN_KEY<\/code>[^<]*✓/);
  const key1 = first.match(/<code>([A-Za-z0-9+/]{43}=)<\/code>/)?.[1];
  const key2 = second.match(/<code>([A-Za-z0-9+/]{43}=)<\/code>/)?.[1];
  assert.equal(Buffer.from(key1, 'base64').length, 32);
  assert.notEqual(key1, key2);
});

test('until the secrets are set, install and the OAuth callback lead to the setup page', async (t) => {
  const calls = mockFetch(t);
  const env = makeEnv();
  delete env.TOKEN_KEY;
  const install = await worker.fetch(new Request('https://app.example/install'), env, makeCtx());
  assert.equal(install.status, 302);
  assert.equal(install.headers.get('location'), '/');
  const req = new Request('https://app.example/oauth/callback?code=c1&state=s1', { headers: { cookie: 'state=s1' } });
  const callback = await worker.fetch(req, env, makeCtx());
  assert.equal(callback.status, 302);
  assert.equal(callback.headers.get('location'), '/');
  assert.equal(calls.length, 0);
  assert.equal(env.TOKENS.data.size, 0);
});

test('before the signing secret is set, answers Slack\'s URL verification so the app can be created from the manifest', async (t) => {
  const calls = mockFetch(t);
  const res = await worker.fetch(unsignedRequest({ type: 'url_verification', challenge: 'abc' }), { TOKENS: fakeKv() }, makeCtx());
  assert.equal(res.status, 200);
  assert.equal(await res.text(), 'abc');
  assert.equal(calls.length, 0);
});

test('before the signing secret is set, ignores every other event', async (t) => {
  const calls = mockFetch(t);
  const ctx = makeCtx();
  const res = await worker.fetch(unsignedRequest(previewEvent), { TOKENS: fakeKv() }, ctx);
  await ctx.done();
  assert.equal(res.status, 401);
  assert.equal(calls.length, 0);
});
