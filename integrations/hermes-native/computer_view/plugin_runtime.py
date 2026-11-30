"""Private tool runtime; dependencies resolved per call, never cached across profiles."""
import json
import re
from urllib.parse import urlsplit
from urllib.request import Request, HTTPRedirectHandler, build_opener

from .auth import snowflake


_DISCORD_ORIGIN = 'https://discord.com/api/v10'
_DISCORD_MESSAGE = re.compile(r'/channels/[1-9][0-9]{0,19}/messages')


class _NoRedirect(HTTPRedirectHandler):
    def __init__(self, reason='Telegram redirect refused'):
        super().__init__()
        self.reason = reason

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError(self.reason)


def telegram_request(token, method, payload):
    if method not in {'getChat', 'sendMessage'}:
        raise ValueError('Unsupported Telegram operation')
    request = Request('https://api.telegram.org/bot' + token + '/' + method,
                      data=json.dumps(payload).encode('utf-8'),
                      headers={'Content-Type': 'application/json'}, method='POST')
    with build_opener(_NoRedirect()).open(request, timeout=15) as response:
        raw = response.read(65537)
    if len(raw) > 65536:
        raise ValueError('Telegram response too large')
    return json.loads(raw)


def discord_message(link):
    """Native link button. The bearer stays in the button URL, never in the message text."""
    return {
        'content': 'Open Computer View. This private link expires shortly.',
        'flags': 4,  # SUPPRESS_EMBEDS; do not preview the bearer URL.
        'allowed_mentions': {'parse': []},
        'components': [{'type': 1, 'components': [{
            'type': 2, 'style': 5, 'label': 'Open Computer View', 'url': link,
        }]}],
    }


def _exact_int(value, expected):
    return type(value) is int and value == expected


def verified_dm_channel(channel, owner_id):
    """Discord type 1 is a 1:1 DM. Group DMs are type 3; guild channels are not type 1."""
    recipients = channel.get('recipients') if isinstance(channel, dict) else None
    recipient = recipients[0] if type(recipients) is list and len(recipients) == 1 else None
    channel_id = channel.get('id') if isinstance(channel, dict) else None
    channel_type = channel.get('type') if isinstance(channel, dict) else None
    if (not isinstance(recipient, dict) or recipient.get('id') != owner_id or
            not _exact_int(channel_type, 1) or not snowflake(channel_id)):
        raise ValueError('private chat verification failed')
    return channel_id


def verified_discord_message(message, channel_id, link):
    if not isinstance(message, dict):
        raise ValueError('invalid delivery receipt')
    rows = message.get('components')
    row = rows[0] if type(rows) is list and len(rows) == 1 and isinstance(rows[0], dict) else None
    buttons = row.get('components') if isinstance(row, dict) else None
    button = buttons[0] if type(buttons) is list and len(buttons) == 1 and isinstance(buttons[0], dict) else None
    if (button is None or not snowflake(message.get('id')) or message.get('channel_id') != channel_id or
            not _exact_int(button.get('type'), 2) or not _exact_int(button.get('style'), 5) or
            button.get('url') != link):
        raise ValueError('invalid delivery receipt')
    return message['id']


def discord_request(token, path, payload):
    if not isinstance(token, str) or not token or token.strip() != token:
        raise ValueError('Discord request failed')
    if path != '/users/@me/channels' and _DISCORD_MESSAGE.fullmatch(path or '') is None:
        raise ValueError('Unsupported Discord operation')
    if not isinstance(payload, dict):
        raise ValueError('Unsupported Discord operation')
    request = Request(
        _DISCORD_ORIGIN + path, data=json.dumps(payload).encode('utf-8'), method='POST',
        headers={'Authorization': 'Bot ' + token, 'Content-Type': 'application/json',
                 'User-Agent': 'ComputerView (private)'})
    try:
        with build_opener(_NoRedirect('Discord redirect refused')).open(request, timeout=15) as response:
            raw = response.read(65537)
    except Exception:
        raise ValueError('Discord request failed') from None
    if len(raw) > 65536:
        raise ValueError('Discord response too large')
    try:
        parsed = json.loads(raw)
    except ValueError:
        raise ValueError('Discord request failed') from None
    if not isinstance(parsed, dict):
        raise ValueError('Discord request failed')
    return parsed


def _data_dir():
    from plugins.plugin_storage import plugin_data_dir
    return plugin_data_dir('computer-view')


def _settings_load(path):
    from .config import Settings
    return Settings.load(path)


def _read(name, default=''):
    from gateway.session_context import get_session_env
    return get_session_env(name, default)


def _secret(name):
    from agent.secret_scope import get_secret
    return get_secret(name)


def _execution_mode():
    from hermes_cli.config import load_config_readonly
    # Require explicit operator selection; never silently alter isolation settings.
    return (load_config_readonly() or {}).get('plugins', {}).get('isolation')


def _controller(data_dir):
    from .control import Controller
    return Controller(data_dir)


class Runtime:
    def __init__(self, ctx, *, data_dir=_data_dir, settings_load=_settings_load,
                 read=_read, secret=_secret, telegram=telegram_request, discord=discord_request,
                 controller_factory=_controller, execution_mode=_execution_mode):
        self.ctx = ctx
        self.data_dir = data_dir
        self.settings_load = settings_load
        self.read = read
        self.secret = secret
        self.telegram = telegram
        self.discord = discord
        self.controller_factory = controller_factory
        self.execution_mode = execution_mode

    def execute(self, tool_name, args, next_call, **kwargs):
        if tool_name not in {'browser_exec', 'computer_use', 'browser_vault'}:
            return next_call(args)
        if not callable(next_call) or self.execution_mode() != 'in_process':
            return json.dumps({'ok': False, 'error': 'computer_view_requires_in_process'})
        data_dir = self.data_dir()
        self.settings_load(data_dir / 'settings.json')
        return self.controller_factory(data_dir).execute(tool_name, args, next_call, **kwargs)

    def call(self, action, args, **context):
        if not isinstance(args, dict) or args:
            return json.dumps({'ok': False, 'error': 'invalid_arguments'})
        from .auth import authorize
        from .store import Store
        store = None
        delivered = False
        try:
            data_dir = self.data_dir()
            settings = self.settings_load(data_dir / 'settings.json')
            owner_id = authorize(
                self.read, owner_id=settings.owner_id, profile=settings.profile,
                owner_uid=settings.owner_uid,
                discord_owner_id=getattr(settings, 'discord_owner_id', ''),
                delivery=getattr(settings, 'delivery', ('telegram',)))
            owner = owner_id  # Canonical settings owner; matches the gateway binding on every platform.
            if action in {'handoff', 'observe'} and self.execution_mode() != 'in_process':
                return json.dumps({'ok': False, 'error': 'computer_view_requires_in_process'})
            if action == 'revoke':
                Store(data_dir / 'access.sqlite3').revoke(owner)
                return json.dumps({'ok': True, 'status': 'revoked'})
            if action == 'open':
                platform = self.read('HERMES_SESSION_PLATFORM', '')
                origin = settings.origin
                host = urlsplit(origin).netloc
                if platform == 'discord':
                    token = self.secret('DISCORD_BOT_TOKEN')
                    if not isinstance(token, str) or not token:
                        raise ValueError('missing credential')
                    channel = self.discord(token, '/users/@me/channels',
                                           {'recipient_id': settings.discord_owner_id})
                    channel_id = verified_dm_channel(channel, settings.discord_owner_id)
                    if self.read('HERMES_SESSION_CHAT_ID', '') != channel_id:
                        raise ValueError('private chat verification failed')
                    store = Store(data_dir / 'access.sqlite3')
                    bearer = store.mint(owner, host)
                    link = origin + '/#token=' + bearer
                    result = self.discord(token, '/channels/' + channel_id + '/messages', discord_message(link))
                    message_id = verified_discord_message(result, channel_id, link)
                    delivered = True
                    return json.dumps({'ok': True, 'status': 'delivered', 'message_id': message_id})
                token = self.secret('TELEGRAM_BOT_TOKEN')
                if not token:
                    raise ValueError('missing credential')
                result = self.telegram(token, 'getChat', {'chat_id': owner_id})
                if (result.get('ok') is not True or type(result['result']['id']) is not int or
                        result['result']['id'] != int(owner_id) or result['result']['type'] != 'private'):
                    raise ValueError('private chat verification failed')
                store = Store(data_dir / 'access.sqlite3')
                bearer = store.mint(owner, host)
                result = self.telegram(token, 'sendMessage', {
                    'chat_id': owner_id, 'text': 'Open Computer View. This private link expires shortly.',
                    'protect_content': True,
                    'reply_markup': {'inline_keyboard': [[{'text': 'Open Computer View',
                                                          'url': origin + '/#token=' + bearer}]]},
                })
                if (result.get('ok') is not True or
                        type(result['result']['message_id']) is not int or result['result']['message_id'] <= 0 or
                        type(result['result']['chat']['id']) is not int or
                        result['result']['chat']['id'] != int(owner_id) or
                        result['result']['chat']['type'] != 'private'):
                    raise ValueError('invalid delivery receipt')
                delivered = True
                return json.dumps({'ok': True, 'status': 'delivered', 'message_id': result['result']['message_id']})
            if action == 'handoff':
                self.controller_factory(data_dir).request_handoff()
                return json.dumps({'ok': True, 'status': 'handoff_requested'})
            if action == 'observe':
                dispatch_context = {key: context[key] for key in ('task_id', 'session_id') if key in context}
                return self.controller_factory(data_dir).observe(lambda: self.ctx.dispatch_tool(
                    'browser_exec', {'code': '# Observe Computer View after handback\nprint(page_info()); print(capture_screenshot())'},
                    **dispatch_context))
            if action == 'status':
                state = self.controller_factory(data_dir).status()
                if state['holder'] not in ('agent', 'human') or type(state['needs_observation']) is not bool:
                    raise ValueError('Invalid controller status')
                return json.dumps({'ok': True, 'holder': state['holder'],
                                   'needs_observation': state['needs_observation']})
            raise ValueError('unknown action')
        except PermissionError:
            return json.dumps({'ok': False, 'error': 'owner_private_session_required'})
        except Exception:
            # Never serialize exception text: Telegram and Discord errors may contain the bot
            # token or URL, response bodies may echo the bearer button, and paths may be private.
            return json.dumps({'ok': False, 'error': 'computer_view_unavailable'})
        finally:
            if store is not None and not delivered:
                try:
                    store.revoke(owner)
                except Exception:
                    pass  # Cleanup must not expose a credential-bearing exception.
