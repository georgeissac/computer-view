import importlib.util
import tempfile
import unittest
from pathlib import Path


class ConfigurationTests(unittest.TestCase):
    def test_config_is_portable_and_stores_no_bot_secret(self):
        spec = importlib.util.find_spec('computer_view.config')
        self.assertIsNotNone(spec, 'Portable configuration is not implemented')
        from computer_view.config import Config
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            config = Config.create(base / 'config.toml', rfb_socket=base / 'rfb.sock',
                                   novnc_dir=base / 'novnc', state_dir=base / 'state',
                                   public_origin='https://view.example', telegram_user_id='1234567')
            loaded = Config.load(config.path)
            self.assertEqual(loaded.rfb_socket, base / 'rfb.sock')
            self.assertEqual(loaded.origin(), 'https://view.example')
            self.assertEqual(loaded.telegram_user_id, '1234567')
            self.assertEqual(loaded.discord_user_id, '')
            self.assertEqual(loaded.discord_token_env, 'DISCORD_BOT_TOKEN')
            self.assertNotIn('TELEGRAM_BOT_TOKEN=', config.path.read_text())
            self.assertNotIn('DISCORD_BOT_TOKEN=', config.path.read_text())
            self.assertEqual(config.path.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(FileExistsError):
                Config.create(config.path, rfb_socket=base / 'other', novnc_dir=base / 'novnc', state_dir=base / 'state')

    def test_unsafe_public_origin_is_rejected(self):
        from computer_view.config import validate_origin
        for value in ('http://example.com', 'https://user:pass@example.com', 'https://example.com/path', 'https://example.com?token=secret', 'https://example.com#secret', 'https://example.com;evil'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_origin(value)
        self.assertEqual(validate_origin('https://view.example/'), 'https://view.example')

    def test_legacy_telegram_config_and_optional_discord_owner_round_trip(self):
        import os
        from computer_view.config import Config
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            state = base / 'state'
            state.mkdir()
            novnc = base / 'novnc'
            novnc.mkdir()
            rfb = base / 'rfb.sock'
            http = state / 'http.sock'
            legacy = base / 'legacy.toml'
            uid = os.getuid()
            legacy.write_text(
                f'state_dir = "{state}"\nrfb_socket = "{rfb}"\nnovnc_dir = "{novnc}"\n'
                f'http_socket = "{http}"\npublic_origin = "https://view.example"\n'
                f'owner_uid = {uid}\ntelegram_user_id = "1234567"\n'
                'telegram_token_env = "TELEGRAM_BOT_TOKEN"\nprofile = "default"\n')
            legacy.chmod(0o600)
            loaded = Config.load(legacy)
            self.assertEqual(loaded.telegram_user_id, '1234567')
            self.assertEqual(loaded.discord_user_id, '')
            self.assertEqual(loaded.owner['discord_id'], '')
            created = Config.create(base / 'both.toml', rfb_socket=rfb, novnc_dir=novnc, state_dir=state,
                                    public_origin='https://view.example', telegram_user_id='1234567',
                                    discord_user_id='99887766')
            self.assertEqual(created.discord_user_id, '99887766')
            self.assertNotIn('super-secret-token', created.path.read_text())
            with self.assertRaises(ValueError):
                Config.create(base / 'bad.toml', rfb_socket=rfb, novnc_dir=novnc, state_dir=state,
                              discord_user_id='not-an-id')


if __name__ == '__main__':
    unittest.main()
