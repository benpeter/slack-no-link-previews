# slack-no-link-previews

A Slack app that removes link previews from your own messages, both website previews and app cards such as GitHub's. Slack adds a preview a moment after you post, and the app removes it right after that. Cards for links to Slack messages stay, and so do other people's messages.

## How it works

When Slack attaches a preview to a message from someone who installed the app, it sends the app a `message_changed` event. The app then calls `chat.update` with that person's token, the message's own blocks and an empty attachments list. That drops the preview without an "(edited)" label, the same result as clicking the x on the preview.

The app leaves a message alone if it has files, forwards another message, links to a Slack message, or has no blocks (text-only messages posted through the API), because updating those could change more than the preview. With a forward or a Slack message card, other previews in that message stay too: `chat.update` rejects those cards passed back as they were (`invalid_attachments`), and rebuilding a forward as a plain attachment loses the avatar, the formatting and the link to the original, and adds "(edited)". Remove the other previews with the x in Slack, or post those links in a separate message.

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

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/benpeter/slack-no-link-previews)

1. Click the button. Cloudflare copies this repo into your GitHub account, creates the KV namespace in your Cloudflare account and deploys the Worker. Every push to your copy deploys it again.
2. Open your Worker's URL. Until the Worker has its secrets, that page takes you through the rest. It links to creating the Slack app from a manifest that already points at your Worker, lists the four secrets to add in the Cloudflare dashboard (the app's Client ID, Client Secret and Signing Secret, plus a random `TOKEN_KEY` it makes for you), and tells you to click Retry, then Save Changes, on the app's Event Subscriptions page.
3. Once the secrets are set, the page shows "Add to Slack".

Your copy is a separate Slack app, so workspace admins may have to approve it. To install it in other workspaces, turn on Public Distribution under Manage Distribution in the app's settings.

### Deploying from GitHub Actions

The Deploy workflow runs the tests on every push and pull request. It deploys only in a repo that has the repository variables `CLOUDFLARE_ACCOUNT_ID` and `SLACK_CLIENT_ID` and the secrets `CLOUDFLARE_API_TOKEN` (Workers Scripts: Edit), `SLACK_CLIENT_SECRET`, `SLACK_SIGNING_SECRET` and `TOKEN_KEY` (`openssl rand -base64 32`; if you change it later, everyone has to install again). `wrangler.jsonc` then needs the id of a KV namespace in that account. That's how <https://slack-no-link-previews.benpeter.workers.dev/> is deployed. Copies made with the button don't have those variables, so the deploy job doesn't run there and Cloudflare deploys them instead.

## Development

`npm test` runs the tests with `node --test`.
