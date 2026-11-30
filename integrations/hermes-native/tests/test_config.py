import json
import os
from pathlib import Path
import pytest


def test_settings_require_explicit_https_origin_and_current_owner(tmp_path):
    from computer_view.config import Settings
    values={'owner_id':'123','profile':'research','owner_uid':os.getuid(),
            'origin':'https://desktop.example', 'rfb_socket':str(tmp_path/'rfb.sock'),
            'novnc_dir':str(tmp_path/'novnc')}
    p=tmp_path/'settings.json'; p.write_text(json.dumps(values)); p.chmod(0o600)
    s=Settings.load(p)
    assert s.origin=='https://desktop.example'
    assert s.rfb_socket==tmp_path/'rfb.sock'
    for change in [{'origin':'http://desktop.example'}, {'origin':'https://user:pass@desktop.example'},
                   {'origin':'https://desktop.example/path'}, {'origin':'https://desktop.example#secret'},
                   {'owner_uid':os.getuid()+1}, {'owner_id':'-123'}, {'rfb_socket':'relative'},
                   {'profile':'../../other'}]:
        p.write_text(json.dumps(values|change))
        with pytest.raises(ValueError): Settings.load(p)


def test_legacy_telegram_settings_default_to_telegram_only(tmp_path):
    from computer_view.config import Settings
    values = {'owner_id': '123', 'profile': 'research', 'owner_uid': os.getuid(),
              'origin': 'https://desktop.example', 'rfb_socket': str(tmp_path / 'rfb.sock'),
              'novnc_dir': str(tmp_path / 'novnc')}
    path = tmp_path / 'settings.json'
    path.write_text(json.dumps(values))
    path.chmod(0o600)
    loaded = Settings.load(path)
    assert loaded.delivery == ('telegram',)
    assert loaded.discord_owner_id == ''
    assert 'DISCORD_BOT_TOKEN' not in path.read_text()
    round_trip = loaded.as_dict()
    path.write_text(json.dumps(round_trip))
    assert Settings.load(path).delivery == ('telegram',)


def test_delivery_accepts_telegram_discord_or_both_and_rejects_secrets(tmp_path):
    from computer_view.config import Settings
    base = {'owner_id': '123', 'profile': 'research', 'owner_uid': os.getuid(),
            'origin': 'https://desktop.example', 'rfb_socket': str(tmp_path / 'rfb.sock'),
            'novnc_dir': str(tmp_path / 'novnc')}
    both = Settings.from_dict(base | {'discord_owner_id': '99887766', 'delivery': ['discord', 'telegram']})
    assert both.delivery == ('telegram', 'discord')
    assert both.discord_owner_id == '99887766'
    discord_only = Settings.from_dict(base | {'delivery': ['discord']})
    assert discord_only.delivery == ('discord',)
    assert discord_only.discord_owner_id == '123'
    for extra in [{'delivery': ['slack']}, {'delivery': 'telegram'}, {'bot_token': 'secret'},
                  {'discord_owner_id': '5'}, {'discord_owner_id': True, 'delivery': ['discord']}]:
        with pytest.raises(ValueError):
            Settings.from_dict(base | extra)
