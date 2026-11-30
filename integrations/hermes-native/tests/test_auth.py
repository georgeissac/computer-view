import os
import pytest


def test_owner_private_telegram_is_required():
    from computer_view.auth import authorize
    identity = {'HERMES_SESSION_PLATFORM': 'telegram', 'HERMES_SESSION_USER_ID': '123',
                'HERMES_SESSION_CHAT_ID': '123', 'HERMES_SESSION_CHAT_TYPE': 'dm',
                'HERMES_SESSION_PROFILE': 'research'}
    assert authorize(identity.get, owner_id='123', profile='research', owner_uid=os.getuid()) == '123'
    for change in [{'HERMES_SESSION_USER_ID':'999'}, {'HERMES_SESSION_CHAT_ID':'-123'},
                   {'HERMES_SESSION_CHAT_TYPE':'group'}, {'HERMES_SESSION_PROFILE':'default'},
                   {'HERMES_SESSION_THREAD_ID':'42'}, {'HERMES_SESSION_PLATFORM':'webhook'},
                   {'HERMES_SESSION_USER_ID':''}]:
        with pytest.raises(PermissionError):
            authorize((identity|change).get, owner_id='123', profile='research', owner_uid=os.getuid())


def test_owner_private_discord_dm_accepts_distinct_channel_id():
    from computer_view.auth import authorize
    identity = {'HERMES_SESSION_PLATFORM': 'discord', 'HERMES_SESSION_USER_ID': '111',
                'HERMES_SESSION_CHAT_ID': '222', 'HERMES_SESSION_CHAT_TYPE': 'dm',
                'HERMES_SESSION_PROFILE': 'research'}
    assert authorize(identity.get, owner_id='123', profile='research', owner_uid=os.getuid(),
                     discord_owner_id='111', delivery=('telegram', 'discord')) == '123'
    for change in [{'HERMES_SESSION_USER_ID': '999'}, {'HERMES_SESSION_CHAT_TYPE': 'group'},
                   {'HERMES_SESSION_CHAT_TYPE': 'channel'}, {'HERMES_SESSION_CHAT_TYPE': 'thread'},
                   {'HERMES_SESSION_THREAD_ID': '7'}, {'HERMES_SESSION_SCOPE_ID': '555'},
                   {'HERMES_SESSION_PARENT_CHAT_ID': '8'}, {'HERMES_SESSION_PLATFORM': 'telegram'},
                   {'HERMES_SESSION_CHAT_ID': ''}]:
        with pytest.raises(PermissionError):
            authorize((identity | change).get, owner_id='123', profile='research', owner_uid=os.getuid(),
                      discord_owner_id='111', delivery=('telegram', 'discord'))


def test_discord_session_is_rejected_until_discord_delivery_is_configured():
    from computer_view.auth import authorize
    identity = {'HERMES_SESSION_PLATFORM': 'discord', 'HERMES_SESSION_USER_ID': '111',
                'HERMES_SESSION_CHAT_ID': '222', 'HERMES_SESSION_CHAT_TYPE': 'dm',
                'HERMES_SESSION_PROFILE': 'research'}
    with pytest.raises(PermissionError):
        authorize(identity.get, owner_id='123', profile='research', owner_uid=os.getuid())
