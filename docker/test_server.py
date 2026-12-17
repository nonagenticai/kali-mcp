#!/usr/bin/env python3
"""Runtime self-test for the abuse-hardening patches inside the built image.

Run inside the image (or against a patched copy with KALI_SERVER_PY pointing at it):
    KALI_MAX_OUTPUT_BYTES=4096 KALI_MAX_CONCURRENT_COMMANDS=2 \
    KALI_COMMAND_TIMEOUT=3 python3 /opt/kali-mcp-hardening/test_server.py

Verifies: bounded output + truncation flags/markers, the concurrency cap (busy
result and slot release), the timeout path, the HTTP request limiter, clean JSON
413/400 rejections, and 429 busy responses from both /api/command and tool routes.
"""
from __future__ import annotations

import importlib.util
import os
import sys
import threading
import time

SERVER_PY = os.environ.get("KALI_SERVER_PY", "/usr/share/mcp-kali-server/server.py")


def load_server():
    spec = importlib.util.spec_from_file_location("kali_server_under_test", SERVER_PY)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main() -> int:
    mod = load_server()
    max_bytes = mod.MAX_OUTPUT_BYTES
    if max_bytes <= 0:
        raise AssertionError(f"MAX_OUTPUT_BYTES must be positive, got {max_bytes}")

    # 1. Normal command works and carries the new flags.
    res = mod.execute_command("echo hello")
    assert res["success"] is True, res
    assert res["stdout"] == "hello\n", res
    assert res["stdout_truncated"] is False and res["stderr_truncated"] is False, res

    # 2. Output cap: a command emitting far more than the cap is truncated in both
    #    streams, gets the marker, and stays bounded in memory.
    count = max_bytes * 4 + 4096
    res = mod.execute_command(
        [
            sys.executable,
            "-c",
            f"import sys; sys.stdout.write('a' * {count}); sys.stderr.write('b' * {count})",
        ]
    )
    assert res["stdout_truncated"] is True, res.get("stdout_truncated")
    assert res["stderr_truncated"] is True, res.get("stderr_truncated")
    assert "[stdout truncated at" in res["stdout"], res["stdout"][-200:]
    assert "[stderr truncated at" in res["stderr"], res["stderr"][-200:]
    assert len(res["stdout"].encode()) < max_bytes + 1024, len(res["stdout"].encode())
    assert len(res["stderr"].encode()) < max_bytes + 1024, len(res["stderr"].encode())
    assert res["stdout"].index("[stdout truncated") <= max_bytes + 200

    # 3. Concurrency cap: fill every slot, then the extra call is rejected with busy
    #    and HTTP-style error metadata, and slots are released afterwards.
    slots = mod.MAX_CONCURRENT_COMMANDS
    timeout = mod.COMMAND_TIMEOUT
    sleep_time = max(0.5, min(3.0, timeout / 2.0))
    results = []

    def run_sleeper():
        results.append(mod.execute_command(f"sleep {sleep_time}"))

    threads = [threading.Thread(target=run_sleeper) for _ in range(slots)]
    for t in threads:
        t.start()
    time.sleep(min(0.5, sleep_time / 4.0))
    busy = mod.execute_command("echo should-not-run")
    assert busy.get("busy") is True, busy
    assert busy["success"] is False and busy["stdout"] == "", busy
    assert "Server busy" in busy.get("error", ""), busy
    for t in threads:
        t.join(timeout=15)
    assert all(r["success"] for r in results), results
    res = mod.execute_command("echo again")
    assert res["success"] is True and res["stdout"] == "again\n", res

    # 4. Timeout: process group is terminated, partial output preserved, timed_out set.
    res = mod.execute_command(
        [
            sys.executable,
            "-c",
            "import sys, time; sys.stdout.write('started\\n'); sys.stdout.flush(); time.sleep(60)",
        ]
    )
    assert res["timed_out"] is True, res
    assert "started" in res["stdout"], res

    # 5. HTTP request concurrency middleware rejects above its cap with 503 and
    #    releases the slot when the returned iterable closes.
    slots = threading.BoundedSemaphore(1)
    started = []

    def dummy_app(environ, start_response):
        started.append(1)
        start_response("200 OK", [("Content-Type", "text/plain")])
        return iter([b"ok"])

    middleware = mod._ConcurrencyLimitMiddleware(dummy_app, slots)
    statuses = []

    def start_response(status, headers):
        statuses.append(status)

    first = middleware({}, start_response)
    blocked_status = []

    def blocked_start_response(status, headers):
        blocked_status.append(status)

    blocked_body = middleware({}, blocked_start_response)
    assert blocked_status == ["503 Service Unavailable"], blocked_status
    assert b"Server busy" in b"".join(blocked_body)
    assert list(first) == [b"ok"]
    first.close()
    # After close the slot is free again.
    released = middleware({}, start_response)
    assert list(released) == [b"ok"]
    released.close()
    assert statuses == ["200 OK", "200 OK"], statuses

    # 6. HTTP routes: an oversized body is a clean JSON 413 (not a 500 wrapping the
    #    Werkzeug exception), malformed JSON is a clean JSON 400.
    client = mod.app.test_client()
    oversized = b'{"command":"echo hi","pad":"' + b"x" * (mod.MAX_REQUEST_BYTES + 1024) + b'"}'
    r = client.post("/api/command", data=oversized, content_type="application/json")
    assert r.status_code == 413, (r.status_code, r.get_data()[:200])
    body = r.get_json()
    assert body and body.get("success") is False, body
    assert "too large" in body.get("error", "").lower(), body
    r = client.post("/api/command", data=b"{not json", content_type="application/json")
    assert r.status_code == 400, (r.status_code, r.get_data()[:200])
    assert r.get_json().get("success") is False, r.get_json()

    # 7. A saturated command cap surfaces as HTTP 429 on both /api/command and the
    #    tool routes, carrying the structured busy payload.
    acquired = 0
    while mod.COMMAND_SLOTS.acquire(blocking=False):
        acquired += 1
    try:
        r = client.post("/api/command", json={"command": "echo should-not-run"})
        assert r.status_code == 429, (r.status_code, r.get_data()[:200])
        assert r.get_json().get("busy") is True, r.get_json()
        r = client.post("/api/tools/nmap", json={"target": "127.0.0.1"})
        assert r.status_code == 429, (r.status_code, r.get_data()[:200])
        assert r.get_json().get("busy") is True, r.get_json()
    finally:
        for _ in range(acquired):
            mod.COMMAND_SLOTS.release()
    assert acquired == mod.MAX_CONCURRENT_COMMANDS, (acquired, mod.MAX_CONCURRENT_COMMANDS)

    print(
        "PASS: hardening self-test (output cap, truncation, concurrency, timeout, "
        "request cap, 413/400 errors, 429 busy routes)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
