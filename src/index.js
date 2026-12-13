import { previewCleanup, verifySignature } from './slack.js';
import { open, seal } from './tokens.js';

export const USER_SCOPES = 'chat:write,channels:history,groups:history,im:history,mpim:history';
const TOKEN_GONE = new Set(['token_revoked', 'invalid_auth', 'account_inactive', 'token_expired']);

const log = (fields) => console.log(JSON.stringify(fields));

const page = (body, status = 200) => new Response(
  `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>No Link Previews</title>
<body style="font:16px/1.5 system-ui,sans-serif;max-width:36rem;margin:3rem auto;padding:0 1rem">${body}</body>`,
  { status, headers: { 'content-type': 'text/html; charset=utf-8' } },
);

async function removePreview({ user, channel, ts, blocks }, env) {
  const key = `user:${user}`;
  const sealed = await env.TOKENS.get(key);
  if (!sealed) return;
  const res = await fetch('https://slack.com/api/chat.update', {
    method: 'POST',
    headers: {
      authorization: `Bearer ${await open(env.TOKEN_KEY, sealed)}`,
      'content-type': 'application/json; charset=utf-8',
    },
    body: JSON.stringify({ channel, ts, blocks, attachments: [] }),
  });
  const result = await res.json();
  if (result.ok) {
    log({ action: 'removed', user, channel, ts });
    return;
  }
  log({ action: 'failed', user, channel, ts, error: result.error });
  if (TOKEN_GONE.has(result.error)) await env.TOKENS.delete(key);
}

async function events(request, env, ctx) {
  const body = await request.text();
  const signed = await verifySignature(
    env.SLACK_SIGNING_SECRET,
    request.headers.get('x-slack-request-timestamp'),
    body,
    request.headers.get('x-slack-signature'),
  );
  if (!signed) return new Response('Invalid signature', { status: 401 });
  const payload = JSON.parse(body);
  if (payload.type === 'url_verification') {
    return new Response(payload.challenge, { headers: { 'content-type': 'text/plain' } });
  }
  const update = payload.type === 'event_callback' ? previewCleanup(payload.event) : null;
  if (update) {
    ctx.waitUntil(removePreview(update, env).catch((e) => log({ action: 'error', message: e.message })));
  }
  return new Response(null, { status: 200 });
}

function install(request, env) {
  const { origin } = new URL(request.url);
  const state = crypto.randomUUID();
  const authorize = new URL('https://slack.com/oauth/v2/authorize');
  authorize.search = new URLSearchParams({
    client_id: env.SLACK_CLIENT_ID,
    user_scope: USER_SCOPES,
    redirect_uri: `${origin}/oauth/callback`,
    state,
  });
  return new Response(null, {
    status: 302,
    headers: {
      location: authorize.href,
      'set-cookie': `state=${state}; Path=/oauth; Max-Age=600; HttpOnly; Secure; SameSite=Lax`,
    },
  });
}

async function callback(request, env) {
  const url = new URL(request.url);
  const state = url.searchParams.get('state');
  const expected = request.headers.get('cookie')?.match(/(?:^|;\s*)state=([^;]+)/)?.[1];
  if (!state || state !== expected) {
    return page('<p>This install link has expired. <a href="/install">Start again</a>.</p>', 400);
  }
  const res = await fetch('https://slack.com/api/oauth.v2.access', {
    method: 'POST',
    headers: {
      authorization: `Basic ${btoa(`${env.SLACK_CLIENT_ID}:${env.SLACK_CLIENT_SECRET}`)}`,
      'content-type': 'application/x-www-form-urlencoded',
    },
    body: new URLSearchParams({ code: url.searchParams.get('code') ?? '', redirect_uri: `${url.origin}/oauth/callback` }).toString(),
  });
  const data = await res.json();
  const user = data.authed_user;
  if (!data.ok || user?.token_type !== 'user' || !user.access_token) {
    log({ action: 'install_failed', error: data.error });
    return page('<p>Slack did not finish the install. <a href="/install">Start again</a>.</p>', 400);
  }
  await env.TOKENS.put(`user:${user.id}`, await seal(env.TOKEN_KEY, user.access_token));
  log({ action: 'installed', user: user.id, team: data.team?.id });
  return page('<h1>Done</h1><p>From now on, link previews on your messages are removed as soon as Slack adds them.</p>');
}

const home = () => page(`<h1>No Link Previews</h1>
<p>Removes link previews, both website previews and app cards such as GitHub's, from your own Slack messages as soon as Slack adds them. Other people's messages stay as they are.</p>
<p><a href="/install">Add to Slack</a></p>`);

export default {
  async fetch(request, env, ctx) {
    const { pathname } = new URL(request.url);
    if (request.method === 'POST' && pathname === '/slack/events') return events(request, env, ctx);
    if (request.method === 'GET' && pathname === '/install') return install(request, env);
    if (request.method === 'GET' && pathname === '/oauth/callback') return callback(request, env);
    if (request.method === 'GET' && pathname === '/') return home();
    return new Response('Not found', { status: 404 });
  },
};
