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


def _messaging_identity(platform, session_profile):
    if platform == 'telegram':
        identity = {'HERMES_SESSION_PLATFORM': 'telegram', 'HERMES_SESSION_USER_ID': '123',
                    'HERMES_SESSION_CHAT_ID': '123', 'HERMES_SESSION_CHAT_TYPE': 'dm',
                    'HERMES_SESSION_PROFILE': session_profile}
        kwargs = {'owner_id': '123'}
    else:
        identity = {'HERMES_SESSION_PLATFORM': 'discord', 'HERMES_SESSION_USER_ID': '111',
                    'HERMES_SESSION_CHAT_ID': '222', 'HERMES_SESSION_CHAT_TYPE': 'dm',
                    'HERMES_SESSION_PROFILE': session_profile}
        kwargs = {'owner_id': '123', 'discord_owner_id': '111', 'delivery': ('discord',)}
    return identity, kwargs


@pytest.mark.parametrize('platform', ['telegram', 'discord'])
def test_empty_session_profile_is_only_the_default_gateway(platform):
    from computer_view.auth import authorize
    allowed = [
        ('default', ''),
        ('default', 'default'),
        ('mira', 'mira'),
    ]
    for configured, session_profile in allowed:
        identity, kwargs = _messaging_identity(platform, session_profile)
        assert authorize(identity.get, profile=configured, owner_uid=os.getuid(), **kwargs) == '123'
    rejected = [
        ('default', 'other'),
        ('mira', ''),
        ('mira', 'default'),
    ]
    for configured, session_profile in rejected:
        identity, kwargs = _messaging_identity(platform, session_profile)
        with pytest.raises(PermissionError):
            authorize(identity.get, profile=configured, owner_uid=os.getuid(), **kwargs)


def test_named_process_profile_cannot_spoof_the_empty_default_binding():
    from computer_view.auth import authorize
    identity, kwargs = _messaging_identity('discord', '')
    identity['HERMES_PROFILE'] = 'mira'
    with pytest.raises(PermissionError):
        authorize(identity.get, profile='default', owner_uid=os.getuid(), **kwargs)
    identity['HERMES_PROFILE'] = ''
    identity['HERMES_HOME'] = '/home/owner/.hermes/profiles/mira'
    with pytest.raises(PermissionError):
        authorize(identity.get, profile='default', owner_uid=os.getuid(), **kwargs)
    identity.pop('HERMES_HOME')
    identity['HERMES_PROFILE'] = 'default'
    assert authorize(identity.get, profile='default', owner_uid=os.getuid(), **kwargs) == '123'


def test_discord_session_is_rejected_until_discord_delivery_is_configured():
    from computer_view.auth import authorize
    identity = {'HERMES_SESSION_PLATFORM': 'discord', 'HERMES_SESSION_USER_ID': '111',
                'HERMES_SESSION_CHAT_ID': '222', 'HERMES_SESSION_CHAT_TYPE': 'dm',
                'HERMES_SESSION_PROFILE': 'research'}
    with pytest.raises(PermissionError):
        authorize(identity.get, owner_id='123', profile='research', owner_uid=os.getuid())
