import json

from pingo.app_log import AppLog


def test_logs_survive_restart_and_exclude_private_payloads(tmp_path):
    log = AppLog(tmp_path / "logs")
    log.write({"event": "message", "text": "secret message", "key": "secret key"})
    log.write({"event": "traffic", "wire_hex": "secret packet"})
    log.write({"event": "progress", "name": "private.txt"})
    log.write({"event": "log", "level": "error", "text": "peer did not authenticate"})
    restored = AppLog(log.root).read()
    assert len(restored["records"]) == 2
    assert restored["records"][-1]["level"] == "error"
    assert "secret" not in log.path.read_text()
    assert "private.txt" not in log.path.read_text()


def test_rotation_is_bounded_and_records_are_chronological(tmp_path):
    log = AppLog(tmp_path / "logs", max_bytes=250, backups=2)
    for code in range(40):
        log.write({"event": "finished", "code": code})
    assert len(list(log.root.iterdir())) == 3
    records = log.read()["records"]
    codes = [r["code"] for r in records]
    assert codes == sorted(codes) and codes[-1] == 39 and len(codes) < 40
    assert all(p.stat().st_size <= 250 for p in log.root.iterdir())


def test_partial_record_is_ignored_and_read_is_limited(tmp_path):
    log = AppLog(tmp_path / "logs")
    for code in range(8):
        log.write({"event": "finished", "code": code})
    with log.path.open("a") as stream:
        stream.write('{"incomplete"')
    assert [r["code"] for r in log.read(limit=3)["records"]] == [5, 6, 7]
    log.write({"event": "finished", "code": 8})
    assert log.read()["records"][-1]["code"] == 8


def test_logging_failure_is_reported_without_crashing(tmp_path):
    log = AppLog(tmp_path / "logs")
    log.path.mkdir()
    log.write({"event": "app_started"})
    assert log.error


def test_long_diagnostics_are_bounded(tmp_path):
    log = AppLog(tmp_path / "logs")
    log.write({"event": "error", "text": "x" * 100000})
    assert len(json.loads(log.path.read_text())["text"]) == 4096


def test_bad_utf8_and_incomplete_json_do_not_hide_later_records(tmp_path):
    log = AppLog(tmp_path / "logs")
    log.path.write_bytes(b'{"code":1}\n\xff\n{"unfinished"\n{"code":2}\n')
    assert [r["code"] for r in log.read()["records"]] == [1, 2]


def test_history_reads_only_the_tail_without_parsing_a_cut_record(tmp_path):
    log = AppLog(tmp_path / "logs", max_bytes=40)
    # The cutoff lands in the long line, not in either complete tail record.
    log.path.write_bytes(b'{"code":0}\n' + b" " * 100000 + b'{"code":1}\n{"code":2}\n')
    records = log.read()["records"]
    assert records == [{"code": 2}]
    log.path.write_bytes(b"x" * 100 + b"\n" + b'{"code":3}\n'.rjust(40))
    assert log.read()["records"] == [{"code": 3}]


def test_zero_backups_still_caps_active_file_and_does_not_save_oversize_record(tmp_path):
    log = AppLog(tmp_path / "logs", max_bytes=256, backups=0)
    for code in range(20):
        log.write({"event": "finished", "code": code})
    assert [p.name for p in log.root.iterdir()] == ["app.jsonl"]
    assert log.path.stat().st_size <= 256
    before = log.path.read_bytes()
    log.write({"event": "error", "text": "x" * 300})
    assert log.error and log.path.read_bytes() == before


def test_configured_log_permissions_apply_to_new_and_rotated_files(tmp_path):
    import os

    if os.name != "posix":
        return
    log = AppLog(tmp_path / "logs", max_bytes=256, backups=1)
    for code in range(15):
        log.write({"event": "finished", "code": code})
    assert all(path.stat().st_mode & 0o777 == 0o600 for path in log.root.iterdir())
