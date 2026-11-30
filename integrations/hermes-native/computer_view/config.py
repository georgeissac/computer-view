"""Explicit profile-scoped settings. This file never contains bot credentials."""
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
from urllib.parse import urlsplit


_REQUIRED = {'owner_id', 'profile', 'owner_uid', 'origin', 'rfb_socket', 'novnc_dir'}
_OPTIONAL = {'discord_owner_id', 'delivery'}
_PLATFORMS = ('telegram', 'discord')


def _delivery(value):
    if not isinstance(value, list) or not value or any(type(item) is not str for item in value):
        raise ValueError('Delivery must be telegram, discord, or both')
    if len(set(value)) != len(value) or any(item not in _PLATFORMS for item in value):
        raise ValueError('Delivery must be telegram, discord, or both')
    return tuple(item for item in _PLATFORMS if item in value)


@dataclass(frozen=True)
class Settings:
    owner_id: str
    profile: str
    owner_uid: int
    origin: str
    rfb_socket: Path
    novnc_dir: Path
    discord_owner_id: str = ''
    delivery: tuple = ('telegram',)

    @classmethod
    def load(cls, path):
        path = Path(path)
        if path.is_symlink() or path.stat().st_uid != os.getuid() or path.stat().st_mode & 0o077:
            raise ValueError('Settings must be owner-only and not a symlink')
        data = json.loads(path.read_text())
        return cls.from_dict(data)

    @classmethod
    def from_dict(cls, data):
        if not isinstance(data, dict) or not _REQUIRED <= set(data) <= _REQUIRED | _OPTIONAL:
            raise ValueError('Invalid settings fields')
        owner = data['owner_id']
        if not isinstance(owner, str) or not re.fullmatch(r'[1-9][0-9]{0,19}', owner):
            raise ValueError('An explicit positive private owner id is required')
        if type(data['owner_uid']) is not int or data['owner_uid'] != os.getuid():
            raise ValueError('Settings must belong to the current Unix account')
        if not isinstance(data['profile'], str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', data['profile']):
            raise ValueError('Invalid profile name')
        origin = data['origin']
        if not isinstance(origin, str):
            raise ValueError('A plain HTTPS origin is required')
        parsed = urlsplit(origin)
        if (parsed.scheme != 'https' or not parsed.hostname or parsed.username or parsed.password or
                parsed.query or parsed.fragment or parsed.path not in ('', '/') or
                origin != origin.strip() or any(c.isspace() for c in origin)):
            raise ValueError('A plain HTTPS origin is required')
        try:
            parsed.port
        except ValueError:
            raise ValueError('Invalid HTTPS port') from None
        rfb, novnc = Path(data['rfb_socket']), Path(data['novnc_dir'])
        if not rfb.is_absolute() or not novnc.is_absolute():
            raise ValueError('Desktop and asset paths must be absolute')
        delivery = _delivery(data.get('delivery', ['telegram']))
        discord_owner_id = data.get('discord_owner_id', '')
        if not isinstance(discord_owner_id, str):
            raise ValueError('An explicit positive private Discord owner id is required')
        if 'discord' in delivery and discord_owner_id == '' and delivery == ('discord',):
            discord_owner_id = owner
        if 'discord' in delivery:
            if not re.fullmatch(r'[1-9][0-9]{0,19}', discord_owner_id):
                raise ValueError('An explicit positive private Discord owner id is required')
        elif discord_owner_id:
            raise ValueError('Discord owner id requires discord delivery')
        return cls(owner, data['profile'], data['owner_uid'], origin.rstrip('/'), rfb, novnc,
                   discord_owner_id, delivery)

    def as_dict(self):
        result = {}
        for name, value in self.__dict__.items():
            if isinstance(value, Path):
                result[name] = str(value)
            elif isinstance(value, tuple):
                result[name] = list(value)
            else:
                result[name] = value
        return result
