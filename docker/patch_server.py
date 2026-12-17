#!/usr/bin/env python3
"""Fail-loud build-time patcher for the mcp-kali-server apt package.

Adds abuse hardening on top of the packaged Flask backend and MCP client:
  * bounded stdout/stderr capture per command (KALI_MAX_OUTPUT_BYTES, default 4 MiB)
    with explicit truncation markers and flags, while still draining the pipe so the
    child never blocks on a full buffer;
  * a global command execution cap (KALI_MAX_CONCURRENT_COMMANDS, default 4) that
    rejects extra concurrent calls immediately instead of spawning unbounded work;
  * a global concurrent HTTP request cap (KALI_MAX_CONCURRENT_REQUESTS, default 32)
    plus a bounded request body size (KALI_MAX_REQUEST_BYTES, default 1 MiB), with
    oversized bodies rejected as a clean JSON 413 and malformed JSON as JSON 400;
  * every tool route surfaces a saturated command cap as HTTP 429, like /api/command;
  * configurable command timeout (KALI_COMMAND_TIMEOUT, default 180 s) and process
    group termination on timeout;
  * health check via shutil.which instead of spawning four subprocesses per probe;
  * the MCP client surfaces HTTP error response bodies (e.g. the 429 busy message).

Every patch site is anchored on expected upstream markers and the build fails if
the package source changes shape.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

DEFAULT_SERVER = "/usr/share/mcp-kali-server/server.py"
DEFAULT_CLIENT = "/usr/share/mcp-kali-server/client.py"

CONFIG_BLOCK = '''_DEFAULT_TIMEOUT = 180


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    try:
        value = int(raw)
    except ValueError:
        logger.warning(f"Invalid integer for {name}={raw!r}; using default {default}")
        return default
    if value <= 0:
        logger.warning(f"Non-positive value for {name}={raw!r}; using default {default}")
        return default
    return value


COMMAND_TIMEOUT = _env_int("KALI_COMMAND_TIMEOUT", _DEFAULT_TIMEOUT)
MAX_OUTPUT_BYTES = _env_int("KALI_MAX_OUTPUT_BYTES", 4 * 1024 * 1024)
MAX_CONCURRENT_COMMANDS = _env_int("KALI_MAX_CONCURRENT_COMMANDS", 4)
MAX_CONCURRENT_REQUESTS = _env_int("KALI_MAX_CONCURRENT_REQUESTS", 32)
MAX_REQUEST_BYTES = _env_int("KALI_MAX_REQUEST_BYTES", 1024 * 1024)
COMMAND_SLOTS = threading.BoundedSemaphore(MAX_CONCURRENT_COMMANDS)
REQUEST_SLOTS = threading.BoundedSemaphore(MAX_CONCURRENT_REQUESTS)

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_REQUEST_BYTES


@app.errorhandler(RequestEntityTooLarge)
def _request_entity_too_large(e):
    """Reject an oversized body with a clean JSON 413 instead of a wrapped 500."""
    return jsonify({
        "success": False,
        "error": f"Request body too large (limit {MAX_REQUEST_BYTES} bytes)",
    }), 413


@app.errorhandler(HTTPException)
def _http_exception(e):
    """Serialise Werkzeug HTTP errors (400 malformed JSON, 413, ...) as JSON."""
    return jsonify({
        "success": False,
        "error": e.description,
    }), e.code


class _GuardedIterable:
    """Release a request slot when the WSGI response iterable is closed."""

    def __init__(self, app_iter, slots):
        self.app_iter = app_iter
        self.slots = slots
        self.closed = False

    def __iter__(self):
        return self

    def __next__(self):
        try:
            return next(self.app_iter)
        except BaseException:
            self.close()
            raise

    def close(self):
        if self.closed:
            return
        self.closed = True
        try:
            close = getattr(self.app_iter, "close", None)
            if close is not None:
                close()
        finally:
            self.slots.release()


class _ConcurrencyLimitMiddleware:
    """Bound the number of simultaneously handled HTTP requests."""

    def __init__(self, wsgi_app, slots):
        self.wsgi_app = wsgi_app
        self.slots = slots

    def __call__(self, environ, start_response):
        if not self.slots.acquire(blocking=False):
            body = (
                b'{"error": "Server busy: too many concurrent requests", '
                b'"busy": true, "success": false}'
            )
            start_response(
                "503 Service Unavailable",
                [
                    ("Content-Type", "application/json"),
                    ("Content-Length", str(len(body))),
                ],
            )
            return [body]
        try:
            app_iter = self.wsgi_app(environ, start_response)
        except BaseException:
            self.slots.release()
            raise
        return _GuardedIterable(app_iter, self.slots)


app.wsgi_app = _ConcurrencyLimitMiddleware(app.wsgi_app, REQUEST_SLOTS)
'''

COMMAND_EXECUTOR_CLASS = '''class CommandExecutor:
    """Class to handle command execution with bounded output and timeout management"""

    def __init__(self, command: Union[str, List[str]], timeout: int = COMMAND_TIMEOUT):
        self.command = command
        self.timeout = timeout
        self.process = None
        self.stdout_data = ""
        self.stderr_data = ""
        self.stdout_thread = None
        self.stderr_thread = None
        self.return_code = None
        self.timed_out = False
        self.stdout_truncated = False
        self.stderr_truncated = False
        self._stdout_chunks: List[bytes] = []
        self._stderr_chunks: List[bytes] = []

    def _read_stream(self, stream, chunks: List[bytes], flag_name: str):
        """Drain a pipe into bounded memory, discarding (not buffering) overflow."""
        total = 0
        truncated = False
        try:
            while True:
                data = stream.read(65536)
                if not data:
                    break
                if isinstance(data, str):
                    data = data.encode("utf-8", "replace")
                if total >= MAX_OUTPUT_BYTES:
                    truncated = True
                    continue
                remaining = MAX_OUTPUT_BYTES - total
                if len(data) > remaining:
                    data = data[:remaining]
                    truncated = True
                chunks.append(data)
                total += len(data)
        except Exception:
            # Stream closed underneath us (timeout/kill); keep what was captured.
            pass
        finally:
            setattr(self, flag_name, truncated)

    def _read_stdout(self):
        self._read_stream(self.process.stdout, self._stdout_chunks, "stdout_truncated")

    def _read_stderr(self):
        self._read_stream(self.process.stderr, self._stderr_chunks, "stderr_truncated")

    def _collect_output(self):
        """Let reader threads finish, then materialise the bounded output strings."""
        deadline = time.monotonic() + 5.0
        for thread in (self.stdout_thread, self.stderr_thread):
            if thread is not None and thread.is_alive():
                remaining = max(0.0, deadline - time.monotonic())
                thread.join(timeout=remaining)
        for thread, stream in (
            (self.stdout_thread, self.process.stdout if self.process else None),
            (self.stderr_thread, self.process.stderr if self.process else None),
        ):
            if thread is not None and thread.is_alive():
                try:
                    if stream is not None:
                        stream.close()
                except Exception:
                    pass
                thread.join(timeout=1.0)

        stdout_text = b"".join(list(self._stdout_chunks)).decode("utf-8", errors="replace")
        stderr_text = b"".join(list(self._stderr_chunks)).decode("utf-8", errors="replace")
        if self.stdout_truncated:
            stdout_text += (
                f"\\n... [stdout truncated at {MAX_OUTPUT_BYTES} bytes; "
                "remaining output discarded] ...\\n"
            )
        if self.stderr_truncated:
            stderr_text += (
                f"\\n... [stderr truncated at {MAX_OUTPUT_BYTES} bytes; "
                "remaining output discarded] ...\\n"
            )
        self.stdout_data = stdout_text
        self.stderr_data = stderr_text

    def execute(self) -> Dict[str, Any]:
        """Execute the command and handle timeout gracefully"""
        logger.info(f"Executing command: {self.command}")

        # Safely parse strings into an execution array, or preserve arrays directly
        if isinstance(self.command, str):
            final_args = shlex.split(self.command)
        elif isinstance(self.command, list):
            final_args = self.command
        else:
            raise ValueError(
                f"CommandExecutor expects a string or list, but got {type(self.command).__name__}"
            )

        try:
            # shell=False is significantly more secure for variable inputs.
            # start_new_session puts the child in its own process group so a timeout
            # terminates the whole tree, not just the first process.
            self.process = subprocess.Popen(
                final_args,
                shell=False,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                bufsize=0,
                start_new_session=True,
            )

            self.stdout_thread = threading.Thread(target=self._read_stdout)
            self.stderr_thread = threading.Thread(target=self._read_stderr)
            self.stdout_thread.daemon = True
            self.stderr_thread.daemon = True
            self.stdout_thread.start()
            self.stderr_thread.start()

            try:
                self.return_code = self.process.wait(timeout=self.timeout)
            except subprocess.TimeoutExpired:
                self.timed_out = True
                logger.warning(
                    f"Command timed out after {self.timeout} seconds. Terminating process group."
                )
                try:
                    os.killpg(self.process.pid, signal.SIGTERM)
                except (ProcessLookupError, PermissionError):
                    self.process.terminate()
                try:
                    self.process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    logger.warning("Process group not responding to termination. Killing.")
                    try:
                        os.killpg(self.process.pid, signal.SIGKILL)
                    except (ProcessLookupError, PermissionError):
                        self.process.kill()
                    try:
                        self.process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        pass
                self.return_code = -1

            self._collect_output()

            # Always consider it a success if we have output, even with timeout
            success = (
                True
                if self.timed_out and (self.stdout_data or self.stderr_data)
                else (self.return_code == 0)
            )

            return {
                "stdout": self.stdout_data,
                "stderr": self.stderr_data,
                "return_code": self.return_code,
                "success": success,
                "timed_out": self.timed_out,
                "partial_results": self.timed_out and (self.stdout_data or self.stderr_data),
                "stdout_truncated": self.stdout_truncated,
                "stderr_truncated": self.stderr_truncated,
            }

        except Exception as e:
            logger.error(f"Error executing command: {str(e)}")
            logger.error(traceback.format_exc())
            if self.process is not None:
                try:
                    if self.process.poll() is None:
                        os.killpg(self.process.pid, signal.SIGKILL)
                        self.process.wait(timeout=5)
                except Exception:
                    pass
            self._collect_output()
            return {
                "stdout": self.stdout_data,
                "stderr": f"Error executing command: {str(e)}\\n{self.stderr_data}",
                "return_code": -1,
                "success": False,
                "timed_out": self.timed_out,
                "partial_results": bool(self.stdout_data or self.stderr_data),
                "stdout_truncated": self.stdout_truncated,
                "stderr_truncated": self.stderr_truncated,
            }
'''

EXECUTE_COMMAND_FUNC = '''def execute_command(command: Union[str, List[str]]) -> Dict[str, Any]:
    """
    Execute a command and return the result, bounded by a global concurrency cap.

    Args:
        command: The command to execute (string or list of strings)

    Returns:
        A dictionary containing the stdout, stderr, and return code
    """
    if not COMMAND_SLOTS.acquire(blocking=False):
        message = (
            f"Server busy: maximum concurrent command executions "
            f"({MAX_CONCURRENT_COMMANDS}) reached; retry after a running command finishes."
        )
        logger.warning("Command rejected: %s", message)
        return {
            "stdout": "",
            "stderr": message,
            "return_code": -1,
            "success": False,
            "timed_out": False,
            "partial_results": False,
            "busy": True,
            "error": message,
            "stdout_truncated": False,
            "stderr_truncated": False,
        }
    try:
        executor = CommandExecutor(command)
        return executor.execute()
    finally:
        COMMAND_SLOTS.release()
'''

GENERIC_COMMAND_FUNC = '''@app.route("/api/command", methods=["POST"])
def generic_command():
    """Execute any command provided in the request."""
    try:
        params = request.json or {}
        command = params.get("command", "")

        if not command:
            logger.warning("Command endpoint called without command parameter")
            return jsonify({
                "error": "Command parameter is required"
            }), 400

        result = execute_command(command)
        return jsonify(result), (429 if result.get("busy") else 200)
    except Exception as e:
        logger.error(f"Error in command endpoint: {str(e)}")
        logger.error(traceback.format_exc())
        return jsonify({
            "error": f"Server error: {str(e)}"
        }), 500


'''

HEALTH_FUNC = '''@app.route("/health", methods=["GET"])
def health_check():
    """Health check endpoint."""
    # Check if essential tools are installed without spawning a subprocess per probe.
    essential_tools = ["nmap", "gobuster", "dirb", "nikto"]
    tools_status = {tool: shutil.which(tool) is not None for tool in essential_tools}

    all_essential_tools_available = all(tools_status.values())

    return jsonify({
        "status": "healthy",
        "message": "Kali Linux Tools API Server is running",
        "tools_status": tools_status,
        "all_essential_tools_available": all_essential_tools_available
    })


'''

CLIENT_OLD = '''
        except requests.exceptions.RequestException as e:
            logger.error(f"Request failed: {str(e)}")
            return {"error": f"Request failed: {str(e)}", "success": False}
'''

CLIENT_NEW = '''
        except requests.exceptions.RequestException as e:
            detail = ""
            response = getattr(e, "response", None)
            if response is not None:
                try:
                    detail = response.text.strip()[:500]
                except Exception:
                    detail = ""
            logger.error(f"Request failed: {str(e)}")
            message = f"Request failed: {str(e)}"
            if detail:
                message = f"{message}: {detail}"
            return {"error": message, "success": False}
'''


def patch_server(path: Path) -> None:
    src = path.read_text()

    # 1. Imports needed by the new code.
    import_anchor = "import shlex\n"
    if src.count(import_anchor) != 1:
        raise SystemExit(f"{path}: expected exactly one {import_anchor!r} import line")
    if "import shutil" in src or "import signal" in src:
        raise SystemExit(f"{path}: imports already patched; refusing to double-patch")
    src = src.replace(import_anchor, import_anchor + "import shutil\nimport signal\nimport time\n", 1)
    flask_import = "from flask import Flask, request, jsonify\n"
    if src.count(flask_import) != 1:
        raise SystemExit(f"{path}: expected exactly one Flask import line")
    src = src.replace(
        flask_import,
        flask_import + "from werkzeug.exceptions import HTTPException, RequestEntityTooLarge\n",
        1,
    )

    # 2. Configuration + request concurrency middleware.
    config_old = "COMMAND_TIMEOUT = 180  # 5 minutes default timeout\n"
    app_anchor = "app = Flask(__name__)\n"
    if src.count(config_old) != 1 or src.count(app_anchor) != 1:
        raise SystemExit(f"{path}: expected config block markers not found exactly once")
    start = src.index(config_old)
    end = src.index(app_anchor) + len(app_anchor)
    src = src[:start] + CONFIG_BLOCK + src[end:]

    # 3. CommandExecutor class (bounded output, process-group timeout).
    class_start = src.index("class CommandExecutor:")
    class_end = src.index("\ndef execute_command(", class_start) + 1
    src = src[:class_start] + COMMAND_EXECUTOR_CLASS + "\n" + src[class_end:]

    # 4. execute_command with global concurrency cap.
    func_start = src.index("def execute_command(command: Union[str, List[str]]) -> Dict[str, Any]:")
    func_end = src.index('\n@app.route("/api/command"', func_start) + 1
    src = src[:func_start] + EXECUTE_COMMAND_FUNC + "\n" + src[func_end:]

    # 5. /api/command returns 429 when concurrency-saturated.
    gen_start = src.index('@app.route("/api/command"')
    gen_end = src.index('@app.route("/api/tools/nmap"', gen_start)
    src = src[:gen_start] + GENERIC_COMMAND_FUNC + src[gen_end:]

    # 6. /health uses shutil.which instead of spawning four subprocesses.
    health_start = src.index('@app.route("/health"')
    health_end = src.index('@app.route("/mcp/capabilities"', health_start)
    src = src[:health_start] + HEALTH_FUNC + src[health_end:]

    # 7. Route error handlers must not turn Werkzeug HTTP errors — notably the 413
    #    raised by MAX_CONTENT_LENGTH while parsing request.json — into a 500.
    except_anchor = "    except Exception as e:\n        logger.error(f\"Error in "
    except_count = src.count(except_anchor)
    if except_count != 11:
        raise SystemExit(f"{path}: expected 11 route except blocks, found {except_count}")
    src = src.replace(
        except_anchor,
        "    except HTTPException:\n        raise\n"
        "    except Exception as e:\n        logger.error(f\"Error in ",
    )

    # 8. Every tool route returns 429 when the command concurrency cap is saturated,
    #    matching /api/command, rather than 200 carrying a busy payload.
    result_line = "        return jsonify(result)\n"
    result_count = src.count(result_line)
    if result_count != 10:
        raise SystemExit(f"{path}: expected 10 plain tool results, found {result_count}")
    src = src.replace(
        result_line,
        "        return jsonify(result), (429 if result.get(\"busy\") else 200)\n",
    )

    # Build-time proof the expected markers are present in the result.
    for marker in (
        "MAX_OUTPUT_BYTES",
        "MAX_CONCURRENT_COMMANDS",
        "COMMAND_SLOTS.acquire(blocking=False)",
        "start_new_session=True",
        "os.killpg",
        "_ConcurrencyLimitMiddleware",
        "shutil.which(tool)",
        "429 if result.get(\"busy\")",
        "from werkzeug.exceptions import HTTPException, RequestEntityTooLarge",
        "@app.errorhandler(RequestEntityTooLarge)",
        "except HTTPException:",
    ):
        if marker not in src:
            raise SystemExit(f"{path}: patched source is missing expected marker: {marker}")

    path.write_text(src)
    print(f"patched {path}")


def patch_client(path: Path) -> None:
    src = path.read_text()
    count = src.count(CLIENT_OLD)
    if count != 2:
        raise SystemExit(
            f"{path}: expected 2 request-exception blocks, found {count}"
        )
    src = src.replace(CLIENT_OLD, CLIENT_NEW)
    for marker in ("detail = response.text.strip()[:500]", "if detail:"):
        if marker not in src:
            raise SystemExit(f"{path}: patched client is missing expected marker: {marker}")
    path.write_text(src)
    print(f"patched {path}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", default=DEFAULT_SERVER)
    parser.add_argument("--client", default=DEFAULT_CLIENT)
    args = parser.parse_args()
    patch_server(Path(args.server))
    patch_client(Path(args.client))
    return 0


if __name__ == "__main__":
    sys.exit(main())
