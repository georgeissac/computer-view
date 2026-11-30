# Security

This Linux alpha grants control of the configured desktop. Treat unused links and session cookies as bearer credentials. Links expire after five minutes and redeem once; sessions last thirty minutes. Use `computer-view --local-owner revoke` to invalidate all outstanding access.

Require a valid HTTPS reverse proxy and owner-only HTTP/RFB Unix sockets. Never publish RFB or CDP ports. Do not expose state databases, bot tokens, proxy configuration or CA private keys. Public CA certificates are not private keys, but only trust certificates whose provenance and fingerprint you have independently verified.

Private delivery can target the configured owner's Telegram chat, Discord DM, or both. Discord delivery reads `DISCORD_BOT_TOKEN` from the environment named by `discord_token_env` and never writes that token to `config.toml`. It posts only to `https://discord.com/api/v10`, refuses redirects, and sends the single-use URL as a link button rather than message text. The command receipt and error text omit the bearer URL and the token. A failed Discord send revokes outstanding links for that owner so an unverified bearer is not left redeemable. Hermes sessions must be the configured user's private DM: guilds, group DMs, threads, and a mismatched user or channel id are rejected before a button is treated as delivered. The same rejection rules continue to apply to Telegram. Either configured private session can mint a link; possession of the link is still enough to redeem it, so do not forward the button.

The gateway enforces same-origin redemption/WebSockets, authenticated assets, stream/redemption limits, and periodic session checks. This is not protection against root or a compromised process running as the configured owner. Human and agent input are not coordinated, and existing browser logins are accessible to anyone granted a session.

## Native Hermes integration

The native candidate under `integrations/hermes-native` has its own
[security boundary](integrations/hermes-native/SECURITY.md). Its explicitly
configured in-process middleware coordinates only supported Hermes tool-dispatch
paths; it is not an OS sandbox or a fence for arbitrary shell/CDP/same-user
programs. Do not apply its takeover guarantees to the standalone gateway or the
older portable skill. Do not install both Python implementations in one virtualenv.

`browser-ca` changes no trust without `--apply`; it must run as the browser user in the browser environment. Trusting a proxy CA permits that proxy to inspect HTTPS. Do not use TLS-warning bypasses or relax private-network protections to solve browsing errors.

Report suspected vulnerabilities privately through this repository's GitHub Security tab: choose **Report a vulnerability**. Private vulnerability reporting is enabled. Do not post working bearer links, cookies, credentials or exploit details publicly. No audited-production or vulnerability-free guarantee is made.
