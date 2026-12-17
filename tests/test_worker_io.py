import json
from io import StringIO

import pytest

from pingo.worker_io import MAX_LINE, iter_events, read_request


def test_maximum_escaped_message_survives_without_reclassification():
    record = {"event": "message", "text": "\0" * 60000}
    assert list(iter_events(StringIO(json.dumps(record) + "\n"))) == [record]
    argv = ["message", "--config", "job.toml", "--", record["text"]]
    assert read_request(StringIO(json.dumps({"argv": argv}))) == argv


@pytest.mark.parametrize("diagnostics", [True, False])
def test_malformed_records_do_not_copy_payloads_or_hide_the_next_event(diagnostics):
    records = [
        '{"event":"message","text":"private unfinished',
        '{"event":"traffic","layer":"icmp","direction":"rx","wire_hex":"private"}',
        '{"event":"error","text":null}',
        "x" * (MAX_LINE * 2) + "private",
        '{"event":"message","text":"hello","reason":"private"}',
    ]
    output = list(iter_events(StringIO("\n".join(records) + "\n"), diagnostics=diagnostics))
    assert "private" not in json.dumps(output)
    assert [x["event"] for x in output] == ["log"] * 4 + ["message"]
    assert all(x["level"] == "warning" for x in output[:4])
    assert output[-1] == {"event": "message", "text": "hello"}


def test_plain_diagnostic_text_is_only_accepted_from_stderr():
    line = "ERROR: local disk is full\n"
    assert list(iter_events(StringIO(line), diagnostics=True)) == [
        {"event": "log", "level": "error", "text": line.strip()}
    ]
    assert "disk" not in list(iter_events(StringIO(line)))[0]["text"]


@pytest.mark.parametrize(
    "data",
    [
        '{"argv":[]}',
        '{"argv":[123]}',
        '{"argv":["other"]}',
        '{"argv":["listen"],"other":1}',
        "x" * (MAX_LINE + 1),
        "[" * 1100 + "]" * 1100,
    ],
)
def test_reject_invalid_requests_before_cli_dispatch(data):
    with pytest.raises(ValueError):
        read_request(StringIO(data))
