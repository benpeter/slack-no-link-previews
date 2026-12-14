import { previewCleanup, verifySignature } from './slack.js';
import { open, seal } from './tokens.js';
import manifest from '../manifest.json' with { type: 'json' };

export const USER_SCOPES = 'chat:write,channels:history,groups:history,im:history,mpim:history';
const TOKEN_GONE = new Set(['token_revoked', 'invalid_auth', 'account_inactive', 'token_expired']);
const SECRETS = {
  SLACK_CLIENT_ID: 'Client ID',
  SLACK_CLIENT_SECRET: 'Client Secret',
  SLACK_SIGNING_SECRET: 'Signing Secret',
  TOKEN_KEY: 'encryption key',
};
const configured = (env) => Object.keys(SECRETS).every((name) => env[name]);

const log = (fields) => console.log(JSON.stringify(fields));

const page = (body, status = 200) => new Response(
  `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>No Link Previews</title>
<body style="font:16px/1.5 system-ui,sans-serif;max-width:36rem;margin:3rem auto;padding:0 1rem">${body}</body>`,
  { status, headers: { 'content-type': 'text/html; charset=utf-8', 'referrer-policy': 'no-referrer' } },
);

async function readTokens(env, user) {
  const stored = await env.TOKENS.get(`user:${user}`);
  return stored ? JSON.parse(stored) : {};
}

async function writeTokens(env, user, tokens) {
  if (Object.keys(tokens).length) await env.TOKENS.put(`user:${user}`, JSON.stringify(tokens));
  else await env.TOKENS.delete(`user:${user}`);
}

async function removePreview({ user, channel, ts, blocks }, teams, env) {
  const tokens = await readTokens(env, user);
  const order = [...teams.filter((team) => tokens[team]), ...Object.keys(tokens).filter((team) => !teams.includes(team))];
  let changed = false;
  for (const team of order) {
    const res = await fetch('https://slack.com/api/chat.update', {
      method: 'POST',
      headers: {
        authorization: `Bearer ${await open(env.TOKEN_KEY, tokens[team])}`,
        'content-type': 'application/json; charset=utf-8',
      },
      body: JSON.stringify({ channel, ts, blocks, attachments: [] }),
    });
    const result = await res.json();
    if (result.ok) {
      log({ action: 'removed', user, team, channel, ts });
      break;
    }
    log({ action: 'failed', user, team, channel, ts, error: result.error });
    if (TOKEN_GONE.has(result.error)) {
      delete tokens[team];
      changed = true;
    }
  }
  if (changed) await writeTokens(env, user, tokens);
}

async function forget(team, users, env) {
  for (const user of users) {
    const tokens = await readTokens(env, user);
    if (!tokens[team]) continue;
    delete tokens[team];
    await writeTokens(env, user, tokens);
    log({ action: 'forgotten', user, team });
  }
}

const challenge = (payload) => new Response(payload.challenge, { headers: { 'content-type': 'text/plain' } });

async function events(request, env, ctx) {
  const body = await request.text();
  if (!env.SLACK_SIGNING_SECRET) {
    // Slack checks the request URL while it creates the app, before its signing secret can be set here.
    let payload;
    try { payload = JSON.parse(body); } catch { payload = null; }
    return payload?.type === 'url_verification' ? challenge(payload) : new Response('Not set up', { status: 401 });
  }
  const signed = await verifySignature(
    env.SLACK_SIGNING_SECRET,
    request.headers.get('x-slack-request-timestamp'),
    body,
    request.headers.get('x-slack-signature'),
  );
  if (!signed) return new Response('Invalid signature', { status: 401 });
  const payload = JSON.parse(body);
  if (payload.type === 'url_verification') return challenge(payload);
  if (payload.type === 'event_callback' && payload.event?.type === 'tokens_revoked') {
    ctx.waitUntil(forget(payload.team_id, payload.event.tokens?.oauth ?? [], env).catch((e) => log({ action: 'error', message: e.message })));
    return new Response(null, { status: 200 });
  }
  const update = payload.type === 'event_callback' ? previewCleanup(payload.event) : null;
  if (update) {
    const teams = [...new Set([payload.team_id, ...(payload.authorizations ?? []).map((a) => a.team_id)])].filter(Boolean);
    ctx.waitUntil(removePreview(update, teams, env).catch((e) => log({ action: 'error', message: e.message })));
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
  const team = data.team?.id;
  if (!data.ok || user?.token_type !== 'user' || !user.access_token || !team) {
    log({ action: 'install_failed', error: data.error });
    return page('<p>Slack did not finish the install. <a href="/install">Start again</a>.</p>', 400);
  }
  const tokens = await readTokens(env, user.id);
  tokens[team] = await seal(env.TOKEN_KEY, user.access_token);
  await writeTokens(env, user.id, tokens);
  log({ action: 'installed', user: user.id, team });
  return page('<h1>Done</h1><p>From now on, link previews on your messages are removed as soon as Slack adds them.</p>');
}

const home = () => page(`<h1>No Link Previews</h1>
<p>Removes link previews, both website previews and app cards such as GitHub's, from your own Slack messages as soon as Slack adds them. Other people's messages stay as they are.</p>
<p><a href="/install">Add to Slack</a></p>
<p>Source, and how to run your own copy: <a href="https://github.com/benpeter/slack-no-link-previews">benpeter/slack-no-link-previews</a></p>`);

function manifestFor(origin) {
  const app = structuredClone(manifest);
  app.oauth_config.redirect_urls = [`${origin}/oauth/callback`];
  app.settings.event_subscriptions.request_url = `${origin}/slack/events`;
  return app;
}

const newKey = () => btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))));

function setup(request, env) {
  const { origin } = new URL(request.url);
  const create = `https://api.slack.com/apps?new_app=1&manifest_json=${encodeURIComponent(JSON.stringify(manifestFor(origin)))}`;
  const items = Object.entries(SECRETS).map(([name, label]) => {
    if (env[name]) return `<li><code>${name}</code>: ${label} ✓</li>`;
    if (name === 'TOKEN_KEY') return `<li><code>${name}</code>: <code>${newKey()}</code>, a random key made for you. It encrypts the stored tokens; if you change it later, everyone has to install again.</li>`;
    return `<li><code>${name}</code>: ${label}</li>`;
  });
  return page(`<h1>Set up No Link Previews</h1>
<p>This Worker needs a Slack app and four secrets before people can install it.</p>
<ol>
<li><a href="${create.replaceAll('&', '&amp;')}">Create the Slack app</a>. Slack opens with a manifest that points at this Worker. Pick the workspace, then click Next and Create.</li>
<li>Add these as secrets of this Worker, with the values from the app's Basic Information page: in the <a href="https://dash.cloudflare.com/?to=/:account/workers-and-pages">Cloudflare dashboard</a>, open the Worker, then Settings, Variables and Secrets, Add, type Secret.
<ul>
${items.join('\n')}
</ul></li>
<li>Reload this page. Once all four are set, it shows the link to add the app to Slack.</li>
</ol>`);
}

const toSetup = () => new Response(null, { status: 302, headers: { location: '/' } });

export default {
  async fetch(request, env, ctx) {
    const { pathname } = new URL(request.url);
    if (request.method === 'POST' && pathname === '/slack/events') return events(request, env, ctx);
    const ready = configured(env);
    if (request.method === 'GET' && pathname === '/install') return ready ? install(request, env) : toSetup();
    if (request.method === 'GET' && pathname === '/oauth/callback') return ready ? callback(request, env) : toSetup();
    if (request.method === 'GET' && pathname === '/') return ready ? home() : setup(request, env);
    return new Response('Not found', { status: 404 });
  },
};
