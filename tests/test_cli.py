from computer_view import cli
import unittest
from pathlib import Path


class IdentityTests(unittest.TestCase):
    def setUp(self):
        self.module = cli
        self.owner = {'unix_uid': 1000, 'telegram_id': '1234567'}

    def test_only_owner_private_telegram_identity_can_request_links(self):
        good = {'HERMES_SESSION_PLATFORM': 'telegram', 'HERMES_SESSION_USER_ID': '1234567',
                'HERMES_SESSION_CHAT_ID': '1234567', 'HERMES_SESSION_CHAT_TYPE': 'dm'}
        self.module.authorize(good, self.owner, uid=1000)
        for change in [
            {'HERMES_SESSION_USER_ID': '999'}, {'HERMES_SESSION_CHAT_ID': '-123'},
            {'HERMES_SESSION_CHAT_TYPE': 'group'}, {'HERMES_SESSION_PLATFORM': 'webhook'},
            {'HERMES_SESSION_PROFILE': 'other'}]:
            with self.subTest(change=change), self.assertRaises(PermissionError):
                self.module.authorize(good | change, self.owner, uid=1000)
        with self.assertRaises(PermissionError):
            self.module.authorize(good, self.owner, uid=999)
        with self.assertRaises(PermissionError):
            self.module.authorize({}, self.owner, uid=1000)
        self.module.authorize({}, self.owner, uid=1000, local_owner=True)
        for partial in ({'HERMES_SESSION_PLATFORM': 'local'},
                        {'HERMES_SESSION_USER_ID': '1234567'},
                        {'HERMES_SESSION_PLATFORM': 'telegram'},
                        {'HERMES_SESSION_PLATFORM': 'local', 'HERMES_SESSION_USER_ID': 'uid:999'}):
            with self.subTest(partial=partial), self.assertRaises(PermissionError):
                self.module.authorize(partial, self.owner, uid=1000, local_owner=True)

    def test_empty_session_profile_is_only_the_default_gateway(self):
        telegram = {'HERMES_SESSION_PLATFORM': 'telegram', 'HERMES_SESSION_USER_ID': '1234567',
                    'HERMES_SESSION_CHAT_ID': '1234567', 'HERMES_SESSION_CHAT_TYPE': 'dm'}
        discord = {'HERMES_SESSION_PLATFORM': 'discord', 'HERMES_SESSION_USER_ID': '111',
                   'HERMES_SESSION_CHAT_ID': '222', 'HERMES_SESSION_CHAT_TYPE': 'dm'}
        default_owner = self.owner | {'profile': 'default', 'discord_id': '111'}
        named_owner = self.owner | {'profile': 'mira', 'discord_id': '111'}
        for base in (telegram, discord):
            self.module.authorize(base | {'HERMES_SESSION_PROFILE': ''}, default_owner, uid=1000)
            self.module.authorize(base | {'HERMES_SESSION_PROFILE': 'default'}, default_owner, uid=1000)
            self.module.authorize(base | {'HERMES_SESSION_PROFILE': 'mira'}, named_owner, uid=1000)
            for session_profile, owner in (
                ('other', default_owner),
                ('', named_owner),
                ('default', named_owner),
            ):
                with self.subTest(platform=base['HERMES_SESSION_PLATFORM'], session_profile=session_profile,
                                  owner=owner['profile']):
                    with self.assertRaises(PermissionError):
                        self.module.authorize(base | {'HERMES_SESSION_PROFILE': session_profile}, owner, uid=1000)
        spoofed = discord | {'HERMES_SESSION_PROFILE': '', 'HERMES_PROFILE': 'mira'}
        with self.assertRaises(PermissionError):
            self.module.authorize(spoofed, default_owner, uid=1000)
        home = discord | {'HERMES_SESSION_PROFILE': '', 'HERMES_HOME': '/home/owner/.hermes/profiles/mira'}
        with self.assertRaises(PermissionError):
            self.module.authorize(home, default_owner, uid=1000)
        explicit = discord | {'HERMES_SESSION_PROFILE': '', 'HERMES_PROFILE': 'default'}
        self.module.authorize(explicit, default_owner, uid=1000)

    def test_telegram_delivery_disables_previews_and_uses_fixed_private_chat(self):
        link = 'https://view.example/open#token=test-only'
        payload = self.module.telegram_payload(self.owner, link)
        self.assertEqual(payload['chat_id'], '1234567')
        self.assertTrue(payload['link_preview_options']['is_disabled'])
        self.assertEqual(payload['reply_markup']['inline_keyboard'][0][0]['url'], link)
        self.assertNotIn(link, payload['text'])


    def test_issued_link_has_secret_only_in_fragment(self):
        import tempfile
        from urllib.parse import urlsplit, parse_qs
        from computer_view.store import Store
        with tempfile.TemporaryDirectory() as directory:
            link = self.module.issue_link(Path(directory), self.owner, 'https://view.example')
            parsed = urlsplit(link)
            self.assertEqual(parsed.path, '/open')
            self.assertEqual(parsed.query, '')
            token = parse_qs(parsed.fragment)['token'][0]
            store = Store(Path(directory) / 'access.sqlite3')
            self.assertIsNotNone(store.redeem(token, 'view.example'))
            with self.assertRaises(ValueError):
                self.module.issue_link(Path(directory), self.owner, 'http://view.example')


    def test_local_revoke_command_invalidates_existing_sessions(self):
        import tempfile
        import subprocess
        import sys
        import json
        import os
        from computer_view.store import Store
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            owner = self.owner | {'unix_uid': os.getuid()}
            from computer_view.config import Config
            config = Config.create(base / 'config.toml', rfb_socket=base / 'rfb.sock', novnc_dir=base / 'novnc', state_dir=base, telegram_user_id=owner['telegram_id'])
            store = Store(base / 'access.sqlite3')
            token = store.mint('uid:' + str(owner['unix_uid']), 'view.example')
            session = store.redeem(token, 'view.example')
            env = {k: v for k, v in os.environ.items() if not k.startswith('HERMES_SESSION_')}
            result = subprocess.run([sys.executable, '-m', 'computer_view', '--config', str(config.path), '--local-owner', 'revoke'], env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)['status'], 'revoked')
            self.assertFalse(store.valid(session, 'view.example'))


class DiscordDeliveryTests(unittest.TestCase):
    def setUp(self):
        self.module = cli
        self.owner = {'unix_uid': 1000, 'telegram_id': '1234567', 'discord_id': '111'}

    def test_private_discord_dm_is_authorized_and_other_chats_are_not(self):
        good = {'HERMES_SESSION_PLATFORM': 'discord', 'HERMES_SESSION_USER_ID': '111',
                'HERMES_SESSION_CHAT_ID': '222', 'HERMES_SESSION_CHAT_TYPE': 'dm'}
        self.module.authorize(good, self.owner, uid=1000)
        for change in [
            {'HERMES_SESSION_USER_ID': '999'}, {'HERMES_SESSION_CHAT_TYPE': 'group'},
            {'HERMES_SESSION_CHAT_TYPE': 'channel'}, {'HERMES_SESSION_CHAT_TYPE': 'thread'},
            {'HERMES_SESSION_THREAD_ID': '7'}, {'HERMES_SESSION_SCOPE_ID': '555'},
            {'HERMES_SESSION_PARENT_CHAT_ID': '8'}, {'HERMES_SESSION_CHAT_ID': ''},
            {'HERMES_SESSION_PLATFORM': 'webhook'}]:
            with self.subTest(change=change), self.assertRaises(PermissionError):
                self.module.authorize(good | change, self.owner, uid=1000)
        missing = dict(self.owner)
        missing['discord_id'] = ''
        with self.assertRaises(PermissionError):
            self.module.authorize(good, missing, uid=1000)

    def test_discord_button_omits_the_bearer_from_message_text(self):
        link = 'https://view.example/open#token=test-only'
        payload = self.module.discord_payload(link)
        button = payload['components'][0]['components'][0]
        self.assertEqual(button['type'], 2)
        self.assertEqual(button['style'], 5)
        self.assertEqual(button['url'], link)
        self.assertNotIn(link, payload['content'])
        self.assertEqual(payload['flags'], 4)

    def _config(self, directory, discord_user_id='111'):
        import os
        from computer_view.config import Config
        base = Path(directory)
        owner = {'unix_uid': os.getuid(), 'discord_id': discord_user_id}
        config = Config.create(base / 'config.toml', rfb_socket=base / 'rfb.sock', novnc_dir=base / 'novnc',
                               state_dir=base, public_origin='https://view.example',
                               telegram_user_id='1234567', discord_user_id=discord_user_id)
        return config, owner

    def test_discord_command_returns_receipt_without_bearer_or_token(self):
        import io
        import os
        import json
        from contextlib import redirect_stderr, redirect_stdout
        from unittest.mock import patch
        from computer_view.store import Store
        captured = []

        def api(token, method, path, payload):
            self.assertEqual(token, 'super-secret')
            self.assertEqual(method, 'POST')
            if path == '/users/@me/channels':
                self.assertEqual(payload, {'recipient_id': '111'})
                return {'id': '222', 'type': 1, 'recipients': [{'id': '111'}]}
            button = payload['components'][0]['components'][0]
            self.assertEqual((button['type'], button['style']), (2, 5))
            self.assertNotIn(button['url'], payload['content'])
            captured.append(button['url'])
            return {'id': '55', 'channel_id': '222', 'components': payload['components']}

        with tempfile_dir() as directory:
            config, owner = self._config(directory)
            env = {key: value for key, value in os.environ.items() if not key.startswith('HERMES_SESSION_')}
            env['DISCORD_BOT_TOKEN'] = 'super-secret'
            out, err = io.StringIO(), io.StringIO()
            with patch.object(self.module, 'server_ready', return_value=True), \
                    patch.object(self.module, 'discord_api', api), \
                    patch.dict(os.environ, env, clear=True), \
                    redirect_stdout(out), redirect_stderr(err):
                code = self.module.main(['--config', str(config.path), '--local-owner', 'discord'])
            self.assertEqual(code, 0, err.getvalue())
            receipt = json.loads(out.getvalue())
            self.assertEqual(receipt['status'], 'sent')
            self.assertEqual(receipt['channel_id'], '222')
            self.assertEqual(receipt['message_id'], '55')
            link = captured[0]
            self.assertNotIn(link, out.getvalue())
            self.assertNotIn('super-secret', out.getvalue() + err.getvalue())
            self.assertIsNotNone(Store(config.state_dir / 'access.sqlite3').redeem(
                link.split('#token=')[1], 'view.example'))

    def test_discord_http_failure_revokes_bearer_and_hides_secrets(self):
        import io
        import os
        import sqlite3
        from contextlib import redirect_stderr, redirect_stdout
        from unittest.mock import patch

        def api(token, method, path, payload):
            if path == '/users/@me/channels':
                return {'id': '222', 'type': 1, 'recipients': [{'id': '111'}]}
            link = payload['components'][0]['components'][0]['url']
            raise OSError('Bot ' + token + ' ' + link)

        with tempfile_dir() as directory:
            config, owner = self._config(directory)
            env = {key: value for key, value in os.environ.items() if not key.startswith('HERMES_SESSION_')}
            env['DISCORD_BOT_TOKEN'] = 'super-secret'
            out, err = io.StringIO(), io.StringIO()
            with patch.object(self.module, 'server_ready', return_value=True), \
                    patch.object(self.module, 'discord_api', api), \
                    patch.dict(os.environ, env, clear=True), \
                    redirect_stdout(out), redirect_stderr(err):
                code = self.module.main(['--config', str(config.path), '--local-owner', 'discord'])
            self.assertEqual(code, 1)
            text = out.getvalue() + err.getvalue()
            self.assertNotIn('super-secret', text)
            self.assertNotIn('#token=', text)
            self.assertNotIn('view.example', text)
            with sqlite3.connect(config.state_dir / 'access.sqlite3') as db:
                self.assertEqual(db.execute('SELECT count(*) FROM links').fetchone()[0], 0)

    def test_guild_session_and_missing_token_do_not_deliver(self):
        import io
        import os
        from contextlib import redirect_stderr, redirect_stdout
        from unittest.mock import patch
        with tempfile_dir() as directory:
            config, owner = self._config(directory)
            called = []
            env = {key: value for key, value in os.environ.items() if not key.startswith('HERMES_SESSION_')}
            env.update({'HERMES_SESSION_PLATFORM': 'discord', 'HERMES_SESSION_USER_ID': '111',
                        'HERMES_SESSION_CHAT_ID': '222', 'HERMES_SESSION_CHAT_TYPE': 'group',
                        'HERMES_SESSION_SCOPE_ID': '555', 'DISCORD_BOT_TOKEN': 'super-secret'})
            err = io.StringIO()
            with patch.object(self.module, 'discord_api', lambda *args: called.append(args)), \
                    patch.dict(os.environ, env, clear=True), \
                    redirect_stdout(io.StringIO()), redirect_stderr(err):
                code = self.module.main(['--config', str(config.path), 'discord'])
            self.assertEqual(code, 1)
            self.assertEqual(called, [])
            self.assertNotIn('super-secret', err.getvalue())
            env.pop('HERMES_SESSION_PLATFORM')
            env.pop('HERMES_SESSION_USER_ID')
            env.pop('HERMES_SESSION_CHAT_ID')
            env.pop('HERMES_SESSION_CHAT_TYPE')
            env.pop('HERMES_SESSION_SCOPE_ID')
            env.pop('DISCORD_BOT_TOKEN')
            err = io.StringIO()
            with patch.object(self.module, 'server_ready', return_value=True), \
                    patch.dict(os.environ, env, clear=True), \
                    redirect_stdout(io.StringIO()), redirect_stderr(err):
                code = self.module.main(['--config', str(config.path), '--local-owner', 'discord'])
            self.assertEqual(code, 1)
            self.assertNotIn('super-secret', err.getvalue())
            self.assertIn('Discord bot token', err.getvalue())

    def test_doctor_reports_configured_delivery_without_requiring_discord(self):
        import io
        import json
        import os
        import socket
        from contextlib import redirect_stdout
        from unittest.mock import patch
        with tempfile_dir() as directory:
            config, owner = self._config(directory, discord_user_id='')
            (config.novnc_dir).mkdir(parents=True, exist_ok=True)
            (config.novnc_dir / 'vnc.html').write_text('fixture')
            with socket.socket(socket.AF_UNIX) as sock:
                sock.bind(str(config.rfb_socket))
                out = io.StringIO()
                env = {key: value for key, value in os.environ.items() if not key.startswith('HERMES_SESSION_')}
                with patch.object(self.module, 'server_ready', return_value=True), \
                        patch.dict(os.environ, env, clear=True), redirect_stdout(out):
                    code = self.module.main(['--config', str(config.path), 'doctor'])
            self.assertEqual(code, 0, out.getvalue())
            findings = json.loads(out.getvalue())
            self.assertTrue(findings['assets'])
            self.assertEqual(findings['delivery'], {'telegram': True, 'discord': False})


def tempfile_dir():
    import tempfile
    return tempfile.TemporaryDirectory()


if __name__ == '__main__':
    unittest.main()
