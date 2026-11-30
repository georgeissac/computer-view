---
name: computer-view
description: "Use when requesting private Computer View access."
---

# Portable Computer View integration

Install the package in the environment that can reach the configured desktop's private RFB Unix socket. Run gateway and HTTPS adapter separately. Set the owner UID, profile, and private Telegram and/or Discord user id with `computer-view init`. Tokens belong in protected environment variables (`TELEGRAM_BOT_TOKEN`, `DISCORD_BOT_TOKEN`), never this skill or config.toml.

For an inherited authorized Hermes session, invoke `computer-view telegram` or `computer-view discord` to send a fresh owner-only button in that same private chat. Use `computer-view link` only when the authorized owner explicitly requests a link here, or `computer-view revoke` to end all access. Supply a nondefault configuration using global `--config PATH` before the subcommand. Do not call `discord` from a Telegram session or `telegram` from a Discord session.

Never fabricate or strip HERMES_SESSION_* identity. Do not use --local-owner to override a messaging identity. Plain owner shell operation requires explicit --local-owner. Never resend cached bearer links or copy a button URL into the chat. Check exit status and the verified delivery receipt; the receipt has no bearer URL. Do not print bot credentials. Discord delivery is limited to the configured user's private DM: server channels, group DMs, and threads are rejected.

See docs/troubleshooting.md for egress policy, NSS trust and host/container checks. Do not widen domain policy without operator approval or bypass TLS validation. This does not register a slash command or install services automatically.
