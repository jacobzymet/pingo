"""Framing for local worker pipes. Never echo malformed records into persistent logs."""

import json
import math

# A 60,000-byte application message can expand sixfold in JSON.
MAX_LINE = 512 * 1024
OPERATIONS = frozenset(("listen", "message", "file", "vpn", "unlock", "probe"))

_EVENT_FIELDS = {
    "state": ("state", "attempt", "delay", "reason"),
    "log": ("text", "level"),
    "error": ("text",),
    "message": ("text",),
    "sent_message": ("text", "result"),
    "received_file": ("name", "size"),
    "sent_file": ("name",),
    "progress": ("done", "total", "phase", "name"),
    "peer_verified": ("peer",),
    "finished": ("code",),
    "traffic": (
        "time",
        "direction",
        "layer",
        "peer",
        "bytes",
        "packets_total",
        "bytes_total",
        "bytes_per_second",
        "source",
        "protocol",
        "window",
        "rtt_ms",
        "wire_hex",
        "dropped_since_last",
    ),
}


def read_request(stream):
    line = stream.readline(MAX_LINE + 1)
    if len(line) > MAX_LINE:
        raise ValueError("desktop request exceeds size limit")
    try:
        request = json.loads(line)
    except (ValueError, RecursionError):
        raise ValueError("invalid desktop request") from None
    if not isinstance(request, dict) or set(request) != {"argv"}:
        raise ValueError("invalid desktop request")
    argv = request["argv"]
    if not isinstance(argv, list) or not argv or not all(isinstance(x, str) for x in argv):
        raise ValueError("invalid desktop arguments")
    if argv[0] not in OPERATIONS:
        raise ValueError("unsupported desktop operation")
    return argv


def _decode(line, diagnostics):
    # stderr also carries the native CLI's ordinary Python logging records.
    if diagnostics and line.startswith(("INFO:", "WARNING:", "ERROR:", "CRITICAL:", "DEBUG:")):
        level = line.split(":", 1)[0].lower()
        return {
            "event": "log",
            "level": "error" if level == "critical" else level,
            "text": line.rstrip()[:4096],
        }
    try:
        record = json.loads(line)
    except (ValueError, RecursionError):
        return None
    if not isinstance(record, dict):
        return None
    kind = record.get("event")
    if not isinstance(kind, str) or kind not in _EVENT_FIELDS:
        return None
    kept = {key: record[key] for key in _EVENT_FIELDS[kind] if key in record}
    if any(type(v) not in (str, int, float) for v in kept.values()):
        return None
    if any(isinstance(v, float) and not math.isfinite(v) for v in kept.values()):
        return None
    if kind in ("message", "sent_message", "log", "error") and not isinstance(
        kept.get("text"), str
    ):
        return None
    if kind == "state" and not isinstance(kept.get("state"), str):
        return None
    if kind == "traffic":
        if kept.get("direction") not in ("tx", "rx") or kept.get("layer") not in ("icmp", "tun"):
            return None
        if any(type(kept.get(k)) is not int for k in ("packets_total", "bytes_total")):
            return None
        if type(kept.get("bytes_per_second")) not in (float, int):
            return None
        if "wire_hex" in kept and not isinstance(kept["wire_hex"], str):
            return None
    if kind in ("log", "error"):
        kept["text"] = kept["text"][:4096]
    return {"event": kind, **kept}


def iter_events(stream, *, diagnostics=False):
    """Drain oversized records in bounded pieces and resume at the next newline."""
    while line := stream.readline(MAX_LINE + 1):
        if len(line) > MAX_LINE:
            while line and not line.endswith("\n"):
                line = stream.readline(MAX_LINE + 1)
            message = "Skipped oversized worker output."
        else:
            event = _decode(line, diagnostics)
            if event is not None:
                yield event
                continue
            message = "Skipped unrecognized worker output."
        yield {"event": "log", "level": "warning", "text": message}
