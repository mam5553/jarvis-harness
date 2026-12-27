"""Local lexical search over code/docs/logs/PDFs using the vendored Xerj binary.

Runs the binary as a short-lived loopback-only node: ``--insecure --bind
127.0.0.1 --port <local> --embed-mode lexical`` (server-only flag). The
``autoindex``/``search`` subcommands reject ``--embed-mode`` directly
("unknown argument"), so lexical mode is enforced for them instead via
``XERJ_EMBED_MODE=lexical``/``XERJ_AUTO_NEURAL=0`` in the subprocess
environment (plus ``XERJ_DISABLE_FEEDBACK=true``), extra safety against the
neural embedder's ~90 MB first-use download. ``XERJ_NO_AUTOSTART=1`` stops
Xerj from starting a detached node outside our own lifecycle, and any
inherited ``XERJ_URL``/``XERJ_API_KEY`` is dropped from the subprocess
environment rather than passed through, since Xerj's own CLI falls back to
those when the matching flag is not the value that was actually consumed
for it — the query is always passed after a literal ``--`` so it can never
itself be parsed as a flag (see ``search()``). Never touches the live
``jarvis-state``/``hub``/``ask``/``corpus`` network features. Off switch
``JARVIS_XERJ=0``. A missing binary leaves Jarvis unchanged: every function
returns ``{"ok": False, "reason": ...}`` instead of raising.

The binary is resolved in this order so the feature keeps working whichever
checkout it runs from (this worktree, the merged main checkout, or any other
clone): an explicit env override (``JARVIS_XERJ_BIN``), then a tools folder
inside the repo (``<repo>/tools/github_tools/xerj/xerj.exe``, never
committed — see ``.gitignore``), then the one stable absolute location the
pinned, hash-verified binary lives at outside any checkout, else
unavailable.
"""

import json
import os
import secrets
from pathlib import Path
import socket
import subprocess
import time
import urllib.error
import urllib.request

_OFF_VALUES = {"0", "false", "no", "off"}
_REPO_ROOT = Path(__file__).resolve().parents[2]
_REPO_TOOLS_BIN = _REPO_ROOT / "tools" / "github_tools" / "xerj" / "xerj.exe"
_VENDOR_ENV = "JARVIS_XERJ_VENDOR_BIN"
_ENV_ALLOWLIST = frozenset(
    {
        "PATH",
        "PATHEXT",
        "SYSTEMROOT",
        "WINDIR",
        "COMSPEC",
        "TEMP",
        "TMP",
        "USERPROFILE",
        "HOME",
        "HOMEDRIVE",
        "HOMEPATH",
        "APPDATA",
        "LOCALAPPDATA",
        "PROGRAMFILES",
        "PROGRAMFILES(X86)",
        "PROGRAMDATA",
        "LANG",
        "LC_ALL",
        "SYSTEMDRIVE",
        "NUMBER_OF_PROCESSORS",
    }
)


def _vendor_binary():
    override = os.environ.get(_VENDOR_ENV, "").strip()
    return Path(override) if override else None


_STARTUP_TIMEOUT = 15.0
_SHUTDOWN_TIMEOUT = 5.0


def _env_off(name):
    return os.environ.get(name, "").strip().lower() in _OFF_VALUES


def enabled():
    return not _env_off("JARVIS_XERJ")


def resolve_binary():
    override = os.environ.get("JARVIS_XERJ_BIN", "").strip()
    if override:
        path = Path(override)
        return path if path.is_file() else None
    vendor = _vendor_binary()
    candidates = (_REPO_TOOLS_BIN,) if vendor is None else (_REPO_TOOLS_BIN, vendor)
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def available():
    return enabled() and resolve_binary() is not None


def _free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def _wait_for_http_ready(url, timeout):
    """Wait for GET / to answer, not just for the TCP port to accept."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=0.5):
                return True
        except urllib.error.HTTPError:
            # Any HTTP response (even an error status) means the handler
            # is up and answering, which is all readiness needs.
            return True
        except (urllib.error.URLError, OSError):
            time.sleep(0.2)
    return False


def _xerj_env(data_dir=None):
    # XERJ_EMBED_MODE/XERJ_AUTO_NEURAL are extra safety against the neural
    # embedder's ~90 MB first-use download; --embed-mode is a server-only
    # flag (autoindex/search reject it), so lexical mode for those
    # subcommands is enforced here instead. XERJ_URL/XERJ_API_KEY are
    # dropped, not just overridden by a flag: xerj's own CLI parsers
    # (xerj-autoindex/src/search.rs) fall back to these env vars whenever
    # --url/--api-key is not the value actually consumed for that flag, so
    # an inherited XERJ_URL must not be able to redirect a search/autoindex
    # call that always passes its own explicit --url. XERJ_NO_AUTOSTART=1
    # stops xerj from starting a detached node outside our own lifecycle if
    # a URL it talks to ever stops answering.
    # Allowlisted environment only: parent API keys/tokens are not inherited.
    env = {k: v for k, v in os.environ.items() if k.upper() in _ENV_ALLOWLIST}
    if data_dir is not None:
        # The vendor publishes by-port pointers under its home directory.
        # Keep those pointers and any other vendor state in the node jail.
        env["HOME"] = env["USERPROFILE"] = str(Path(data_dir).resolve())
    env["XERJ_DISABLE_FEEDBACK"] = "true"
    env["XERJ_EMBED_MODE"] = "lexical"
    env["XERJ_AUTO_NEURAL"] = "0"
    env["XERJ_NO_AUTOSTART"] = "1"
    return env


class XerjUnavailable(RuntimeError):
    pass


class XerjNode:
    """A short-lived, loopback-only Xerj node with its own data directory."""

    def __init__(self, data_dir, *, binary=None, startup_timeout=_STARTUP_TIMEOUT):
        self.binary = Path(binary) if binary else resolve_binary()
        if self.binary is None:
            raise XerjUnavailable("xerj binary unavailable")
        self.data_dir = Path(data_dir).resolve()
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.startup_timeout = startup_timeout
        self.port = None
        self.process = None
        self._stdout_file = None
        self._stderr_file = None
        # Per-run ephemeral key replaces the static placeholder key.
        self.api_key = secrets.token_urlsafe(32)

    @property
    def url(self):
        return f"http://127.0.0.1:{self.port}"

    def _env(self):
        return _xerj_env(self.data_dir)

    def __enter__(self):
        self.port = _free_port()
        # Xerj writes a banner and progress lines to stdout/stderr; left as
        # unread pipes, the OS pipe buffer fills and the node blocks on
        # write instead of answering HTTP. Redirect both to files instead.
        self._stdout_file = open(self.data_dir / "node-stdout.log", "wb")
        self._stderr_file = open(self.data_dir / "node-stderr.log", "wb")
        try:
            self.process = subprocess.Popen(
                [
                    str(self.binary),
                    "--insecure",
                    "--bind",
                    "127.0.0.1",
                    "--port",
                    str(self.port),
                    "--data-dir",
                    str(self.data_dir),
                    "--embed-mode",
                    "lexical",
                ],
                stdout=self._stdout_file,
                stderr=self._stderr_file,
                env=self._env(),
            )
        except OSError as exc:
            self._close_log_files()
            raise XerjUnavailable(f"xerj node failed to start: {exc}") from None
        if not _wait_for_http_ready(self.url, self.startup_timeout):
            stopped = self._terminate()
            reason = "xerj node did not start listening in time"
            if not stopped:
                reason += " (and failed to terminate the stuck process)"
            raise XerjUnavailable(reason)
        return self

    def __exit__(self, exc_type, exc, tb):
        stopped = self._terminate()
        if not stopped:
            raise XerjUnavailable("xerj node failed to terminate") from exc
        return False

    def _close_log_files(self):
        for handle in (self._stdout_file, self._stderr_file):
            if handle is not None:
                try:
                    handle.close()
                except OSError:
                    pass
        self._stdout_file = None
        self._stderr_file = None

    def _terminate(self):
        """Stop ``self.process`` if one exists. Returns True if the process
        is confirmed stopped (or there was none), False if it may still be
        running — callers must not discard that outcome silently."""
        if self.process is None:
            self._close_log_files()
            return True
        stopped = self.process.poll() is not None
        try:
            if stopped:
                pass
            elif os.name == "nt":
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(self.process.pid)],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=_SHUTDOWN_TIMEOUT,
                    check=False,
                )
                self.process.wait(timeout=_SHUTDOWN_TIMEOUT)
                stopped = True
            else:
                self.process.terminate()
                try:
                    self.process.wait(timeout=_SHUTDOWN_TIMEOUT)
                    stopped = True
                except subprocess.TimeoutExpired:
                    self.process.kill()
                    self.process.wait(timeout=_SHUTDOWN_TIMEOUT)
                    stopped = True
        except (OSError, subprocess.TimeoutExpired, subprocess.SubprocessError):
            stopped = False
        if not stopped and self.process.poll() is None:
            try:
                self.process.kill()
                self.process.wait(timeout=_SHUTDOWN_TIMEOUT)
            except (OSError, subprocess.TimeoutExpired):
                pass
        stopped = self.process.poll() is not None
        if stopped:
            self.process = None
        self._close_log_files()
        return stopped


def _run_cli(binary, args, *, timeout, data_dir):
    try:
        result = subprocess.run(
            [str(binary), *args],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
            env=_xerj_env(data_dir),
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"ok": False, "reason": f"xerj_cli_error:{type(exc).__name__}"}
    if result.returncode != 0:
        return {
            "ok": False,
            "reason": "xerj_cli_nonzero_exit",
            "stderr": (result.stderr or "")[:500],
        }
    return {"ok": True, "stdout": result.stdout or ""}


_SEARCH_PREFIX = "ax"  # xerj autoindex's own default prefix; search must match it.


def autoindex(node, folder, *, timeout=120):
    folder = Path(folder).resolve()
    if (
        node.data_dir == folder
        or node.data_dir in folder.parents
        or folder in node.data_dir.parents
    ):
        return {"ok": False, "reason": "data_dir_inside_indexed_folder"}
    # --embed-mode is a server-only flag; autoindex rejects it with
    # "unknown argument". Lexical mode is already enforced via the
    # XERJ_EMBED_MODE/XERJ_AUTO_NEURAL env (see _xerj_env) and the server's
    # own --embed-mode lexical at startup.
    return _run_cli(
        node.binary,
        [
            "autoindex",
            str(folder),
            "--state-dir",
            str(node.data_dir / "autoindex-state"),
            "--api-key",
            node.api_key,  # Ephemeral per-run key; prevents vendor fallback to local credential files.
            "--url",
            node.url,
            "--prefix",
            _SEARCH_PREFIX,
        ],
        timeout=timeout,
        data_dir=node.data_dir,
    )


def search(node, query, *, limit=5, timeout=30):
    if not isinstance(query, str) or not query.strip():
        return {"ok": False, "reason": "empty_query"}
    outcome = _run_cli(
        node.binary,
        [
            "search",
            # All options before "--"; the query goes after it. Xerj's
            # search CLI parses args by matching literal flag names
            # (xerj-autoindex/src/search.rs); a query of "--api-key" or
            # "--url" placed before the real flags would itself be
            # consumed as that flag and swallow the next argument (e.g.
            # our own --url value) as its own. "--" forces everything
            # after it to be the positional query, verbatim, no matter
            # what it looks like.
            "--url",
            node.url,
            "--api-key",
            node.api_key,
            "--prefix",
            _SEARCH_PREFIX,
            "-k",
            str(limit),
            "--json",
            "--",
            query,
        ],
        timeout=timeout,
        data_dir=node.data_dir,
    )
    if not outcome["ok"]:
        return outcome
    try:
        payload = json.loads(outcome["stdout"])
    except ValueError:
        return {
            "ok": False,
            "reason": "unparsable_json",
            "stdout": outcome["stdout"][:500],
        }
    return {"ok": True, "query": query, "limit": limit, "result": payload}


def local_search(folder, query, *, data_dir, limit=5):
    """Autoindex ``folder`` into ``data_dir`` and search it. Never raises."""
    if not enabled():
        return {"ok": False, "reason": "disabled"}
    folder = Path(folder).resolve()
    data_dir = Path(data_dir).resolve()
    if data_dir == folder or data_dir in folder.parents or folder in data_dir.parents:
        return {"ok": False, "reason": "data_dir_overlaps_indexed_folder"}
    try:
        with XerjNode(data_dir) as node:
            indexed = autoindex(node, folder)
            if not indexed["ok"]:
                return {"ok": False, "reason": "autoindex_failed", "detail": indexed}
            return search(node, query, limit=limit)
    except XerjUnavailable as exc:
        return {"ok": False, "reason": str(exc)}
