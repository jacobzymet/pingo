"""Validated desktop profiles. connections.json, not a derived TOML file, is authoritative."""

import ipaddress
import json
import re
import uuid
from dataclasses import fields
from pathlib import Path

from .config import MAX_CONFIG_BYTES, Config
from .local_storage import atomic_write, atomic_write_bytes, read_regular

CONFIG_FIELDS = frozenset(field.name for field in fields(Config))
MAX_STORE_BYTES = 4 * 1024 * 1024


def defaults(root):
    return {
        "name": "My connection",
        "bind": "0.0.0.0",
        "receive_dir": str(root / "received"),
        "retry_seconds": 0.75,
        "attempts": 8,
        "max_file_bytes": 64 * 1024**2,
        "max_receive_bytes": 256 * 1024**2,
        "reconnects": 10,
        "resume_retention": 86400,
        "wintun_dll": "",
        "address": "10.77.0.1/30",
        "interface": "pingo0",
        "routes": [],
        "allowed_source": [],
        "dns": [],
        "no_dns": False,
        "default_route": False,
        "kill_switch": None,
        "vpn_listen": False,
    }


def config_text(profile):
    # JSON string quoting is compatible with TOML basic strings here if non-BMP
    # characters stay literal (JSON surrogate-pair escapes are invalid TOML).
    def literal(value):
        return json.dumps(value, ensure_ascii=False).replace("\x7f", "\\u007f")

    return "".join(f"{key} = {literal(profile[key])}\n" for key in sorted(CONFIG_FIELDS))


def config_for(profile, root):
    return Config.from_data({key: profile[key] for key in CONFIG_FIELDS}, root)


def check_id(identifier):
    if not isinstance(identifier, str) or not re.fullmatch(r"[0-9a-f]{32}", identifier):
        raise ValueError("invalid connection identity")


def validate_profile(data, root, *, restoring=False):
    """Use the same schema at both boundaries. Restoring never opens a user's key."""
    if not isinstance(data, dict):
        raise ValueError("invalid connection settings")
    base = defaults(root)
    known = set(base) | CONFIG_FIELDS | {"id"}
    if set(data) - known or (restoring and set(data) != known):
        raise ValueError("invalid or incomplete connection settings")
    profile = {**base, **data}
    if "id" not in profile or (not restoring and profile["id"] in ("", None)):
        profile["id"] = uuid.uuid4().hex
    check_id(profile["id"])
    if not isinstance(profile["name"], str) or not profile["name"].strip():
        raise ValueError("Give this connection a name.")
    profile["name"] = profile["name"].strip()[:80]
    for field in ("key_file", "receive_dir"):
        path = profile.get(field)
        if not isinstance(path, str) or not path.strip() or "\0" in path:
            raise ValueError(f"Choose a {field.replace('_', ' ')}.")
        if not restoring:
            profile[field] = str(Path(path).expanduser().resolve())
    for field, low, high in (("reconnects", 0, 20), ("resume_retention", 60, 604800)):
        if type(profile[field]) is not int or not low <= profile[field] <= high:
            raise ValueError(f"{field} must be {low}..{high}")
    if not isinstance(profile["address"], str):
        raise ValueError("invalid tunnel address")
    ipaddress.IPv4Interface(profile["address"])
    if not isinstance(profile["interface"], str) or not re.fullmatch(
        r"[A-Za-z0-9_-]{1,15}", profile["interface"]
    ):
        raise ValueError("Interface name must contain 1..15 letters, numbers, '_' or '-'.")
    for field in ("routes", "allowed_source", "dns"):
        items = profile[field]
        if not isinstance(items, list) or len(items) > 32:
            raise ValueError(f"{field} must be a list of at most 32 addresses")
        parse = ipaddress.IPv4Address if field == "dns" else ipaddress.IPv4Network
        for item in items:
            if not isinstance(item, str):
                raise ValueError(f"{field} entries must be IPv4 strings")
            parse(item)
        profile[field] = list(items)
    for field in ("no_dns", "default_route", "vpn_listen"):
        if type(profile[field]) is not bool:
            raise ValueError(f"invalid {field}")
    if profile["kill_switch"] is not None and type(profile["kill_switch"]) is not bool:
        raise ValueError("invalid kill switch setting")
    if not isinstance(profile["wintun_dll"], str) or "\0" in profile["wintun_dll"]:
        raise ValueError("invalid driver path")
    config = config_for(profile, root)
    if len(config_text(profile).encode("utf-8")) > MAX_CONFIG_BYTES:
        raise ValueError("connection configuration is too large")
    if not restoring:
        config.key()
    return profile


class ConnectionStore:
    def __init__(self, root, warn):
        self.root = root
        self.path = root / "connections.json"
        self.warn = warn
        self.profiles = {}
        self.selected = None
        self._damaged = None
        self._read_failure = None
        self._load()

    def _load(self):
        try:
            contents = read_regular(self.path, MAX_STORE_BYTES)
        except FileNotFoundError:
            return
        except (ValueError, OSError) as exc:
            # Never replace a store whose original bytes we could not read.
            self._read_failure = str(exc)
            self.warn(f"Could not read saved connections: {exc}")
            return
        try:
            document = json.loads(contents.decode("utf-8"))
            if not isinstance(document, dict) or not isinstance(document.get("profiles"), dict):
                raise ValueError("invalid saved connections")
            for identifier, data in document["profiles"].items():
                try:
                    profile = validate_profile(data, self.root, restoring=True)
                    if profile["id"] != identifier:
                        raise ValueError("mismatched connection identity")
                except (TypeError, ValueError):
                    self._damaged = contents
                    continue
                self.profiles[identifier] = profile
            selected = document.get("selected")
            if isinstance(selected, str) and selected in self.profiles:
                self.selected = selected
            else:
                self.selected = next(iter(self.profiles), None)
        except (ValueError, RecursionError):
            self._damaged = contents
        if self._damaged is not None:
            self.warn("Invalid saved connections were skipped. The original will be kept on save.")

    def get(self, identifier):
        if not isinstance(identifier, str) or identifier not in self.profiles:
            raise ValueError("Choose or create a connection first.")
        return self.profiles[identifier]

    def config_path(self, identifier):
        check_id(identifier)
        return self.root / (identifier + ".toml")

    def _commit(self, profiles, selected):
        if self._read_failure is not None:
            raise ValueError(f"Cannot overwrite unreadable saved connections: {self._read_failure}")
        text = json.dumps({"profiles": profiles, "selected": selected}, indent=2)
        if len(text) > MAX_STORE_BYTES:  # ensure_ascii defaults to True
            raise ValueError("saved connections exceed storage limit")
        if self._damaged is not None:
            copy = self.root / f"connections-recovery-{uuid.uuid4().hex}.json"
            atomic_write_bytes(copy, self._damaged)
            self._damaged = None
            self.warn(f"Original connection settings preserved in {copy.name}.")
        atomic_write(self.path, text)
        self.profiles, self.selected = profiles, selected

    def select(self, identifier):
        self.get(identifier)
        self._commit(self.profiles, identifier)
        return identifier

    def save(self, data):
        profile = validate_profile(data, self.root)
        identifier = profile["id"]
        self._commit({**self.profiles, identifier: profile}, identifier)
        # Retain the standalone CLI copy for compatibility. A cache failure is a
        # warning, not a failed save: worker snapshots use only the committed profile.
        try:
            atomic_write(self.config_path(identifier), config_text(profile))
        except OSError as exc:
            self.warn(f"Connection saved, but its TOML copy could not be updated: {exc}")
        return profile
