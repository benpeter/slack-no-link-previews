# slack-no-link-previews

A Slack app that removes link previews from your own messages, both website previews and app cards such as GitHub's. Slack adds a preview a moment after you post, and the app removes it right after that. Other people's messages stay as they are.

## How it works

When Slack attaches a preview to a message from someone who installed the app, it sends the app a `message_changed` event. The app then calls `chat.update` with that person's token, the message's own blocks and an empty attachments list. That drops the preview without an "(edited)" label, the same result as clicking the x on the preview.

The app leaves a message alone if it has files, forwards another message, or has no blocks (text-only messages posted through the API), because updating those could change more than the preview. A forward is the one case where previews stay visible: `chat.update` rejects the forwarded message passed back as it was (`invalid_attachments`), and rebuilding it as a plain attachment loses the avatar, the formatting and the link to the original, and adds "(edited)". Remove those previews with the x in Slack, or post links in a separate message from the forward.

It runs as a Cloudflare Worker. Workers KV holds one record per user with a token for each workspace they installed the app in, each encrypted with AES-GCM. A user has the same ID in every workspace of an Enterprise Grid org, so the app tries the token for the workspace the event came from first and then the user's others. When Slack revokes a token, it sends a `tokens_revoked` event and the app deletes that token.

## Scopes

User scopes only, no bot user:

| Scope | Used for |
| --- | --- |
| `chat:write` | updating your own messages |
| `channels:history`, `groups:history`, `im:history`, `mpim:history` | message events from public and private channels, DMs and group DMs |

## Install

Open <https://slack-no-link-previews.benpeter.workers.dev/> and click "Add to Slack". To stop it, remove the app's access in Slack, and the app deletes your token.

In an Enterprise Grid org, an install covers the channels of the workspace you picked plus your DMs and group DMs. For channels of another workspace, install it there as well. Workspace admins may have to approve the app first.

## What the operator sees

Whoever runs the Worker can use your token, which can read your conversations and post as you. It is encrypted at rest, and the key can't be read back from GitHub or Cloudflare, but code deployed to the Worker can decrypt it. Slack also sends the Worker every message in the conversations you're in, from everyone, because its message events have no filter for your own messages. The Worker reads only the attachment fields and logs user ID, workspace, channel ID and timestamp. Cloudflare's Workers Logs keep request URLs and headers for 7 days, but no request bodies, so message text isn't stored.

If you don't want to trust the operator with that, run your own copy.

## Run your own

1. Create a Slack app from `manifest.json`, with your Worker's host in the redirect and request URLs. Leave out `event_subscriptions` at first: Slack checks the request URL straight away, and the Worker can only answer once it has the signing secret.
2. Create a KV namespace with `npx wrangler kv namespace create TOKENS`, and put its id, your `account_id` and the app's client ID into `wrangler.jsonc`.
3. Add these repository secrets: `CLOUDFLARE_API_TOKEN` (Workers Scripts: Edit), `SLACK_CLIENT_SECRET`, `SLACK_SIGNING_SECRET` and `TOKEN_KEY` (`openssl rand -base64 32`). Changing `TOKEN_KEY` later makes the stored tokens unreadable, so everyone has to install again.
4. Push to `main`. The Deploy workflow runs the tests and deploys the Worker with those secrets.
5. Add `event_subscriptions` to the app's manifest.

## Development

`npm test` runs the tests with `node --test`.
