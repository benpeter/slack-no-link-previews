import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { previewCleanup, verifySignature } from '../src/slack.js';

const blocks = [{ type: 'rich_text', elements: [] }];
const githubCard = { id: 1, app_unfurl_url: 'https://github.com/o/r/issues/1', is_app_unfurl: true };
const webPreview = { id: 1, from_url: 'https://example.com/', original_url: 'https://example.com/', service_name: 'example.com' };
const forward = { id: 1, from_url: 'https://x.slack.com/archives/C2/p1', is_share: true, text: 'forwarded' };
const slackCard = { id: 1, from_url: 'https://x.slack.com/archives/C2/p1', original_url: 'https://x.slack.com/archives/C2/p1', is_msg_unfurl: true, footer: 'Slack Conversation' };

const changed = (message) => ({
  type: 'message',
  subtype: 'message_changed',
  channel: 'C1',
  message: { type: 'message', user: 'U1', ts: '1.000100', blocks, ...message },
});

const sign = (secret, ts, body) => `v0=${createHmac('sha256', secret).update(`v0:${ts}:${body}`).digest('hex')}`;

test('previewCleanup returns the update for a website preview added to a message', () => {
  assert.deepEqual(previewCleanup(changed({ attachments: [webPreview] })), {
    user: 'U1', channel: 'C1', ts: '1.000100', blocks,
  });
});

test('previewCleanup returns the update for an app card such as GitHub', () => {
  assert.deepEqual(previewCleanup(changed({ attachments: [githubCard] })), {
    user: 'U1', channel: 'C1', ts: '1.000100', blocks,
  });
});

test('previewCleanup handles a new message that already carries a preview', () => {
  const event = { type: 'message', channel: 'C1', user: 'U1', ts: '1.000100', blocks, attachments: [webPreview] };
  assert.deepEqual(previewCleanup(event), { user: 'U1', channel: 'C1', ts: '1.000100', blocks });
});

test('previewCleanup handles a thread reply also sent to the channel', () => {
  const event = changed({ subtype: 'thread_broadcast', thread_ts: '1.000000', attachments: [githubCard] });
  assert.deepEqual(previewCleanup(event), { user: 'U1', channel: 'C1', ts: '1.000100', blocks });
});

test('previewCleanup ignores a message without attachments', () => {
  assert.equal(previewCleanup(changed({})), null);
  assert.equal(previewCleanup(changed({ attachments: [] })), null);
});

test('previewCleanup leaves a forwarded message alone', () => {
  assert.equal(previewCleanup(changed({ attachments: [forward] })), null);
  assert.equal(previewCleanup(changed({ attachments: [webPreview, forward] })), null);
});

test('previewCleanup leaves a message with a card for a Slack message link alone', () => {
  assert.equal(previewCleanup(changed({ attachments: [slackCard] })), null);
  assert.equal(previewCleanup(changed({ attachments: [webPreview, slackCard] })), null);
});

test('previewCleanup leaves a message without blocks alone', () => {
  assert.equal(previewCleanup(changed({ blocks: undefined, attachments: [webPreview] })), null);
});

test('previewCleanup leaves a message with files alone', () => {
  assert.equal(previewCleanup(changed({ files: [{ id: 'F1' }], attachments: [webPreview] })), null);
});

test('previewCleanup ignores other message subtypes and other events', () => {
  assert.equal(previewCleanup({ type: 'message', subtype: 'message_deleted', channel: 'C1', previous_message: {} }), null);
  assert.equal(previewCleanup({ type: 'message', subtype: 'bot_message', channel: 'C1', bot_id: 'B1', ts: '1.0', blocks, attachments: [webPreview] }), null);
  assert.equal(previewCleanup(changed({ subtype: 'channel_join', attachments: [webPreview] })), null);
  assert.equal(previewCleanup({ type: 'reaction_added' }), null);
});

test('previewCleanup ignores a changed message without an author', () => {
  assert.equal(previewCleanup(changed({ user: undefined, attachments: [webPreview] })), null);
});

test('verifySignature accepts a request signed with the signing secret', async () => {
  const ts = '1797200000';
  assert.equal(await verifySignature('secret', ts, 'body', sign('secret', ts, 'body'), 1797200000 * 1000), true);
});

test('verifySignature rejects a request signed with another secret', async () => {
  const ts = '1797200000';
  assert.equal(await verifySignature('secret', ts, 'body', sign('other', ts, 'body'), 1797200000 * 1000), false);
});

test('verifySignature rejects a request older than five minutes', async () => {
  const ts = '1797200000';
  assert.equal(await verifySignature('secret', ts, 'body', sign('secret', ts, 'body'), (1797200000 + 301) * 1000), false);
});

test('verifySignature rejects a request without signature headers', async () => {
  assert.equal(await verifySignature('secret', null, 'body', null, 1797200000 * 1000), false);
});
