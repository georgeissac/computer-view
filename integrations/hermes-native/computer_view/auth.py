"""Fail-closed authorization from Hermes's task-local session identity."""
import os
import re
from collections.abc import Callable
from pathlib import Path


_OWNER_ID = re.compile(r'[1-9][0-9]{0,19}')


def snowflake(value) -> bool:
    """True for a decimal Discord/Telegram id without a leading zero or a bool."""
    return isinstance(value, str) and _OWNER_ID.fullmatch(value) is not None


def _platforms(delivery) -> set:
    if not isinstance(delivery, (tuple, list)) or not delivery:
        raise PermissionError('Computer View delivery is not configured')
    platforms = set(delivery)
    if not platforms <= {'telegram', 'discord'}:
        raise PermissionError('Computer View delivery is not configured')
    return platforms


def profile_matches(read: Callable, profile: str) -> bool:
    """True when this Hermes session belongs to the configured profile.

    Hermes v0.23.5 binds ``HERMES_SESSION_PROFILE`` to ``""`` for the default profile
    on a single-profile gateway, and for the multiplex gateway's default route. Named
    profiles stamp the profile name, so a non-empty value must match exactly. The empty
    binding is accepted only for ``profile == "default"``. ``HERMES_PROFILE`` or a
    ``profiles/<name>`` ``HERMES_HOME`` that names another profile cannot use that
    allowance. Multiplex itself is not a denial: a named multiplex route sets
    ``source.profile`` rather than leaving the session profile empty.
    """
    session_profile = read('HERMES_SESSION_PROFILE', '') or ''
    if session_profile == profile:
        return True
    if session_profile or profile != 'default':
        return False
    process_profile = read('HERMES_PROFILE', '') or ''
    if process_profile and process_profile != 'default':
        return False
    home = read('HERMES_HOME', '') or ''
    if home:
        path = Path(home)
        if path.parent.name == 'profiles' and path.name not in ('', 'default'):
            return False
    return True


def authorize(read: Callable, *, owner_id: str, profile: str, owner_uid: int,
              discord_owner_id: str = '', delivery=('telegram',)) -> str:
    """Return the canonical access owner after the calling session matches a configured DM.

    The returned id is ``owner_id`` for every accepted platform. The gateway binds
    capabilities to that settings field, including when Discord uses a different user id.
    """
    if os.getuid() != owner_uid or not owner_id or not str(owner_id).isdigit():
        raise PermissionError('Computer View owner is not configured for this account')
    platform = read('HERMES_SESSION_PLATFORM', '')
    if not profile_matches(read, profile):
        raise PermissionError('Computer View belongs to a different profile')
    platforms = _platforms(delivery)
    if platform == 'telegram':
        if 'telegram' not in platforms:
            raise PermissionError('Computer View tools require the owner private Telegram session')
        if (read('HERMES_SESSION_USER_ID', '') != owner_id or
                read('HERMES_SESSION_CHAT_ID', '') != owner_id or
                read('HERMES_SESSION_CHAT_TYPE', '') != 'dm' or
                read('HERMES_SESSION_THREAD_ID', '')):
            raise PermissionError('Computer View is restricted to the owner private Telegram chat')
        return owner_id
    if platform == 'discord':
        # Hermes uses chat_type "dm" only for a 1:1 DMChannel. Guild channels and group DMs are
        # "group" (or "thread") and carry a guild scope id. The DM channel id is not the user id.
        if ('discord' not in platforms or not snowflake(discord_owner_id) or
                read('HERMES_SESSION_USER_ID', '') != discord_owner_id or
                read('HERMES_SESSION_CHAT_TYPE', '') != 'dm' or
                read('HERMES_SESSION_THREAD_ID', '') or
                read('HERMES_SESSION_SCOPE_ID', '') or
                read('HERMES_SESSION_PARENT_CHAT_ID', '') or
                not snowflake(read('HERMES_SESSION_CHAT_ID', ''))):
            raise PermissionError('Computer View is restricted to the owner private Discord DM')
        return owner_id
    raise PermissionError('Computer View tools require the owner private Telegram or Discord session')
