import json
import os
from pathlib import Path

import pytest

from pingo.config import MAX_CONFIG_BYTES, Config, generate_key
from pingo.local_storage import atomic_write
from pingo.profiles import MAX_STORE_BYTES, ConnectionStore


def store_at(root):
    notices = []
    return ConnectionStore(root, notices.append), notices


def valid_input(root):
    key = root / "peer.key"
    if not key.exists():
        generate_key(key)
    return {"peer": "192.0.2.10", "key_file": str(key)}


def test_selection_changes_only_after_disk_commit(tmp_path, monkeypatch):
    store, _ = store_at(tmp_path)
    first = store.save(valid_input(tmp_path))
    second = store.save({**first, "id": None, "name": "two"})

    def full(*_):
        raise OSError("disk full")

    monkeypatch.setattr("pingo.profiles.atomic_write", full)
    with pytest.raises(OSError, match="disk full"):
        store.select(first["id"])
    assert store.selected == store_at(tmp_path)[0].selected == second["id"]


@pytest.mark.parametrize("bad", [{"default_route": "False"}, {"dns": [7]}, {"reconnects": 100}])
def test_skip_invalid_saved_profile_keep_valid_and_preserve_original(tmp_path, bad):
    store, _ = store_at(tmp_path)
    first = store.save(valid_input(tmp_path))
    second = store.save({**first, "id": None})
    document = json.loads(store.path.read_bytes())
    document["profiles"][second["id"]].update(bad)
    raw = json.dumps(document).encode()
    store.path.write_bytes(raw)
    reopened, warnings = store_at(tmp_path)
    assert reopened.profiles == {first["id"]: first}
    assert reopened.selected == first["id"] and warnings
    assert reopened.path.read_bytes() == raw
    reopened.select(first["id"])
    assert next(tmp_path.glob("connections-recovery-*.json")).read_bytes() == raw
    assert store_at(tmp_path)[0].profiles == reopened.profiles


def test_unreadable_store_is_never_replaced(tmp_path):
    path = tmp_path / "connections.json"
    with path.open("wb") as stream:
        stream.truncate(MAX_STORE_BYTES + 1)
    store, notices = store_at(tmp_path)
    assert notices and not store.profiles
    with pytest.raises(ValueError, match="Cannot overwrite"):
        store.save(valid_input(tmp_path))
    assert path.stat().st_size == MAX_STORE_BYTES + 1


def test_offline_key_does_not_remove_existing_profile_on_restart(tmp_path):
    store, _ = store_at(tmp_path)
    saved = store.save(valid_input(tmp_path))
    Path(saved["key_file"]).unlink()
    restored, notices = store_at(tmp_path)
    assert restored.get(saved["id"]) == saved and not notices


def test_derived_copy_failure_does_not_roll_back_committed_profile(tmp_path, monkeypatch):
    store, notices = store_at(tmp_path)

    def miss_copy(path, text):
        if path.suffix == ".toml":
            raise PermissionError("copy is locked")
        atomic_write(path, text)

    monkeypatch.setattr("pingo.profiles.atomic_write", miss_copy)
    saved = store.save(valid_input(tmp_path))
    assert notices and "TOML copy" in notices[-1]
    assert store_at(tmp_path)[0].get(saved["id"]) == saved


def test_non_bmp_path_survives_toml_and_json_round_trip(tmp_path):
    store, _ = store_at(tmp_path)
    folder = tmp_path / "received-🌍"
    saved = store.save({**valid_input(tmp_path), "receive_dir": str(folder)})
    assert Config.load(store.config_path(saved["id"])).receive_dir == folder
    assert store_at(tmp_path)[0].get(saved["id"])["receive_dir"] == str(folder)


def test_config_read_uses_size_limit(tmp_path):
    path = tmp_path / "config.toml"
    data = b'peer="192.0.2.10"\nkey_file="peer.key"\n'
    path.write_bytes(data.ljust(MAX_CONFIG_BYTES))
    assert Config.load(path).peer == "192.0.2.10"
    with path.open("ab") as stream:
        stream.write(b" ")
    with pytest.raises(ValueError, match="exceeds"):
        Config.load(path)


@pytest.mark.skipif(os.name != "posix", reason="named FIFO")
def test_reject_non_regular_config_without_waiting(tmp_path):
    path = tmp_path / "config"
    os.mkfifo(path)
    with pytest.raises(ValueError, match="regular file"):
        Config.load(path)


def test_atomic_write_failure_before_replace_leaves_original(tmp_path, monkeypatch):
    path = tmp_path / "existing"
    path.write_bytes(b"old")

    def fail(_):
        raise OSError("flush failed")

    monkeypatch.setattr("pingo.local_storage.os.fsync", fail)
    with pytest.raises(OSError, match="flush"):
        atomic_write(path, "new")
    assert path.read_bytes() == b"old" and list(tmp_path.iterdir()) == [path]
