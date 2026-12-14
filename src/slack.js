const encoder = new TextEncoder();
const MAX_AGE_SECONDS = 300;

export async function verifySignature(secret, timestamp, body, signature, now = Date.now()) {
  if (!timestamp || !signature) return false;
  const age = Math.abs(now / 1000 - Number(timestamp));
  if (!(age <= MAX_AGE_SECONDS)) return false;
  const hex = signature.startsWith('v0=') ? signature.slice(3) : '';
  if (!/^[0-9a-f]{64}$/.test(hex)) return false;
  const mac = Uint8Array.from(hex.match(/../g), (byte) => parseInt(byte, 16));
  const key = await crypto.subtle.importKey('raw', encoder.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']);
  return crypto.subtle.verify('HMAC', key, mac, encoder.encode(`v0:${timestamp}:${body}`));
}

// Forwards (is_share) and cards for Slack message links (is_msg_unfurl) can't be passed back to chat.update.
const isPreview = (attachment) => !attachment.is_share && !attachment.is_msg_unfurl
  && Boolean(attachment.from_url || attachment.app_unfurl_url || attachment.is_app_unfurl);

export function previewCleanup(event) {
  if (event?.type !== 'message') return null;
  const message = event.subtype === 'message_changed' ? event.message : event;
  if (!message || (message.subtype && message.subtype !== 'thread_broadcast')) return null;
  if (!message.user || !message.blocks?.length || message.files?.length) return null;
  const attachments = message.attachments ?? [];
  if (!attachments.length || !attachments.every(isPreview)) return null;
  return { user: message.user, channel: event.channel, ts: message.ts, blocks: message.blocks };
}
