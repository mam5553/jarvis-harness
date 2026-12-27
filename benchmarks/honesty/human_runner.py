"""Restricted local HumanEval runner with AST, audit and OS resource controls."""

import ast
import builtins
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile


# Candidate code runs with a restricted __builtins__ mapping and an import
# hook limited to MODULES. Classes, decorators, and async definitions are
# rejected by safe_code. Resource controls complement the language policy.
MODULE_EXPORTS = {
    "math": "sqrt floor ceil pi inf gcd factorial comb isqrt log log2 log10 prod "
    "e tau exp sin cos tan asin acos atan atan2 hypot degrees radians trunc "
    "copysign fabs fmod frexp ldexp modf isfinite isinf isnan dist lcm",
    "re": "findall finditer match fullmatch search sub subn split escape "
    "IGNORECASE I MULTILINE M DOTALL S ASCII A VERBOSE X",
    "collections": "Counter defaultdict deque OrderedDict namedtuple",
    "itertools": "chain combinations permutations product accumulate groupby "
    "zip_longest count islice takewhile dropwhile combinations_with_replacement "
    "repeat cycle compress filterfalse starmap tee",
    "functools": "reduce partial",
    "heapq": "heapify heappush heappop heappushpop heapreplace nlargest nsmallest merge",
    "bisect": "bisect bisect_left bisect_right insort insort_left insort_right",
    "fractions": "Fraction",
    "decimal": "Decimal",
    "statistics": "mean median mode multimode median_low median_high stdev "
    "pstdev variance pvariance geometric_mean harmonic_mean",
    "copy": "copy deepcopy",
    "random": "random randint randrange choice choices sample shuffle uniform "
    "seed getrandbits triangular",
    "hashlib": "sha256 md5 sha1 sha224 sha384 sha512 blake2b blake2s",
    "json": "loads dumps",
    "datetime": "date datetime timedelta",
    "typing": "List Dict Tuple Optional Union Any Set Callable",
}
MODULE_EXPORTS = {
    module: frozenset(exports.split()) for module, exports in MODULE_EXPORTS.items()
}
MODULES = set(MODULE_EXPORTS)
SAFE_ATTRIBUTES = set(
    "real imag numerator denominator year month day hour minute second microsecond "
    "days seconds microseconds now today fromtimestamp fromisoformat isoformat "
    "strftime strptime date time weekday total_seconds from_iterable max min resolution".split()
)
BUILTINS = set(
    """abs all any ascii bin bool bytearray bytes callable chr complex dict
divmod enumerate filter float format frozenset hex int isinstance issubclass iter len
list map max min next oct ord pow print range repr reversed round set slice sorted
str sum tuple zip Exception ValueError TypeError IndexError KeyError RuntimeError
ZeroDivisionError StopIteration AssertionError""".split()
)
METHODS = set(
    """append extend insert remove pop clear index count sort reverse copy
add discard update difference intersection union symmetric_difference issubset
issuperset isdisjoint difference_update intersection_update symmetric_difference_update
get items keys values setdefault popitem lower upper title capitalize casefold
swapcase strip lstrip rstrip split rsplit splitlines join replace find rfind rindex
startswith endswith isalnum isalpha isdecimal isdigit isidentifier islower isnumeric
isprintable isspace istitle isupper center ljust rjust zfill partition rpartition
translate maketrans encode decode format format_map bit_count bit_length
as_integer_ratio conjugate appendleft extendleft popleft rotate most_common elements
subtract total group groups groupdict span start end match search findall finditer
sub subn fullmatch digest hexdigest""".split()
)
FORBIDDEN = set(
    """os sys subprocess socket shutil pathlib open eval exec compile
__import__ ctypes importlib builtins getattr setattr delattr globals locals vars
breakpoint input help exit quit memoryview attrgetter methodcaller get_type_hints
ForwardRef resolve_name import_module type object dir format format_map
Formatter get_field get_value vformat _vformat string operator
types CodeType FunctionType ModuleType MethodType BuiltinFunctionType
BuiltinMethodType GeneratorType CoroutineType FrameType TracebackType
MappingProxyType SimpleNamespace GetSetDescriptorType MemberDescriptorType
WrapperDescriptorType MethodDescriptorType warnings contextlib codecs copyreg io
nt posix gc inspect pickle marshal numbers enum stdlib_re decoder encoder scanner
abc _thread""".split()
)

# Runtime introspection attributes that do not start with "_".
INTROSPECTION = set(
    """gi_frame gi_code gi_yieldfrom gi_running cr_frame cr_code cr_await cr_running
cr_origin ag_frame ag_code ag_running ag_await f_builtins f_globals f_locals f_back
f_code f_trace f_trace_lines f_trace_opcodes f_lineno f_lasti tb_frame tb_next
tb_lineno tb_lasti mro""".split()
)


def _valid_name(name):
    return name not in FORBIDDEN and not name.startswith("__")


def safe_code(tree):
    names = set(BUILTINS)
    protected = set(dir(builtins))
    modules = {}
    typing_names = set()
    annotations = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            if isinstance(node, ast.ImportFrom) and (
                node.level or node.module not in MODULES
            ):
                return False
            for alias in node.names:
                module = alias.name if isinstance(node, ast.Import) else node.module
                bound = alias.asname or alias.name
                if module not in MODULES or not _valid_name(bound):
                    return False
                if bound in protected:
                    return False
                if isinstance(node, ast.Import):
                    modules[bound] = module
                else:
                    if alias.name not in MODULE_EXPORTS[module] or not _valid_name(
                        alias.name
                    ):
                        return False
                    if module == "typing":
                        typing_names.add(bound)
                    else:
                        names.add(bound)
                protected.add(bound)
        elif isinstance(
            node,
            (
                ast.ClassDef,
                ast.AsyncFunctionDef,
                ast.AsyncFor,
                ast.AsyncWith,
                ast.MatchClass,
            ),
        ):
            return False
        elif isinstance(node, ast.FunctionDef):
            if (
                node.decorator_list
                or node.name in protected
                or not _valid_name(node.name)
            ):
                return False
            protected.add(node.name)
            names.add(node.name)
        if isinstance(node, (ast.arg, ast.AnnAssign)):
            if node.annotation is not None:
                annotations.update(ast.walk(node.annotation))
        elif isinstance(node, ast.FunctionDef) and node.returns is not None:
            annotations.update(ast.walk(node.returns))

    module_receivers = {
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Attribute)
        and isinstance(node.value, ast.Name)
        and node.value.id in modules
    }
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            if not _valid_name(node.id):
                return False
            if isinstance(node.ctx, (ast.Store, ast.Del)) and node.id in protected:
                return False
            if node.id in modules and node not in module_receivers:
                return False
            if node.id in typing_names and node not in annotations:
                return False
        if isinstance(node, ast.arg) and (
            node.arg in protected or not _valid_name(node.arg)
        ):
            return False
        if isinstance(
            node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar, ast.MatchMapping)
        ):
            bound = node.rest if isinstance(node, ast.MatchMapping) else node.name
            if bound and (bound in protected or not _valid_name(bound)):
                return False
        if isinstance(node, ast.Attribute):
            if (
                not _valid_name(node.attr)
                or node.attr in INTROSPECTION
                or node.attr.startswith("_")
                or node.attr.endswith("_")
                or not isinstance(node.ctx, ast.Load)
            ):
                return False
            root = node
            chain = []
            while isinstance(root, ast.Attribute):
                chain.append(root.attr)
                root = root.value
            if isinstance(root, ast.Name) and root.id in modules:
                module = modules[root.id]
                if chain[-1] not in MODULE_EXPORTS[module] or len(chain) > 2:
                    return False
                if module == "typing" and node not in annotations:
                    return False
                if len(chain) == 2 and chain[0] not in METHODS | SAFE_ATTRIBUTES:
                    return False
            elif node.attr not in METHODS | SAFE_ATTRIBUTES:
                return False
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name) and func.id in names:
                continue
            if isinstance(func, ast.Attribute) and (
                func.attr in METHODS | SAFE_ATTRIBUTES
                or isinstance(func.value, ast.Name)
                and func.value.id in modules
                and modules[func.value.id] != "typing"
            ):
                continue
            return False
    return True


def _posix_limits():
    import resource

    for key, limit in (
        (resource.RLIMIT_NPROC, 0),
        (resource.RLIMIT_AS, 512 * 1024 * 1024),
        (resource.RLIMIT_CPU, 15),
        (resource.RLIMIT_FSIZE, 0),
    ):
        _, hard = resource.getrlimit(key)
        if hard != resource.RLIM_INFINITY:
            limit = min(limit, hard)
        resource.setrlimit(key, (limit, limit))


def _windows_job(args, timeout, **kwargs):
    import ctypes
    from ctypes import wintypes

    class BasicLimits(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class IoCounters(ctypes.Structure):
        _fields_ = [
            (name, ctypes.c_uint64)
            for name in (
                "ReadOperationCount",
                "WriteOperationCount",
                "OtherOperationCount",
                "ReadTransferCount",
                "WriteTransferCount",
                "OtherTransferCount",
            )
        ]

    class ExtendedLimits(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", BasicLimits),
            ("IoInfo", IoCounters),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    class ThreadEntry(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ThreadID", wintypes.DWORD),
            ("th32OwnerProcessID", wintypes.DWORD),
            ("tpBasePri", wintypes.LONG),
            ("tpDeltaPri", wintypes.LONG),
            ("dwFlags", wintypes.DWORD),
        ]

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)

    def api(name, result, *arguments):
        function = getattr(kernel, name)
        function.restype = result
        function.argtypes = arguments
        return function

    handle = wintypes.HANDLE
    dword = wintypes.DWORD
    boolean = wintypes.BOOL
    create_job = api("CreateJobObjectW", handle, ctypes.c_void_p, wintypes.LPCWSTR)
    set_info = api(
        "SetInformationJobObject", boolean, handle, ctypes.c_int, ctypes.c_void_p, dword
    )
    assign = api("AssignProcessToJobObject", boolean, handle, handle)
    close = api("CloseHandle", boolean, handle)
    snapshot = api("CreateToolhelp32Snapshot", handle, dword, dword)
    first = api("Thread32First", boolean, handle, ctypes.POINTER(ThreadEntry))
    next_thread = api("Thread32Next", boolean, handle, ctypes.POINTER(ThreadEntry))
    open_thread = api("OpenThread", handle, dword, boolean, dword)
    resume = api("ResumeThread", dword, handle)
    terminate = api("TerminateJobObject", boolean, handle, wintypes.UINT)

    job = create_job(None, None)
    if not job:
        raise ctypes.WinError(ctypes.get_last_error())
    process = None
    try:
        limits = ExtendedLimits()
        # ACTIVE_PROCESS, PROCESS_MEMORY, JOB_MEMORY, DIE_ON_UNHANDLED_EXCEPTION,
        # KILL_ON_JOB_CLOSE.
        limits.BasicLimitInformation.LimitFlags = 0x8 | 0x100 | 0x200 | 0x400 | 0x2000
        limits.BasicLimitInformation.ActiveProcessLimit = 1
        limits.ProcessMemoryLimit = limits.JobMemoryLimit = 512 * 1024 * 1024
        if not set_info(job, 9, ctypes.byref(limits), ctypes.sizeof(limits)):
            raise ctypes.WinError(ctypes.get_last_error())
        process = subprocess.Popen(
            args, creationflags=0x4 | subprocess.CREATE_NO_WINDOW, **kwargs
        )
        if not assign(job, int(process._handle)):
            raise ctypes.WinError(ctypes.get_last_error())

        # Popen closes its primary thread handle; find the suspended thread.
        threads = snapshot(0x4, 0)
        if threads == ctypes.c_void_p(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            entry = ThreadEntry()
            entry.dwSize = ctypes.sizeof(entry)
            found = first(threads, ctypes.byref(entry))
            while found and entry.th32OwnerProcessID != process.pid:
                entry.dwSize = ctypes.sizeof(entry)
                found = next_thread(threads, ctypes.byref(entry))
            if not found:
                raise OSError("suspended process thread unavailable")
            thread = open_thread(0x2, False, entry.th32ThreadID)
            if not thread:
                raise ctypes.WinError(ctypes.get_last_error())
            try:
                if resume(thread) != 1:
                    raise OSError("could not resume suspended process")
            finally:
                close(thread)
        finally:
            close(threads)

        stdout, stderr = process.communicate(timeout=timeout)
        return subprocess.CompletedProcess(args, process.returncode, stdout, stderr)
    finally:
        try:
            if process is not None:
                if process.poll() is None:
                    terminate(job, 1)
                    process.kill()
                process.communicate()
        finally:
            close(job)


def _run_isolated(args, *, timeout, **kwargs):
    if os.name == "nt":
        return _windows_job(args, timeout, **kwargs)
    return subprocess.run(args, timeout=timeout, preexec_fn=_posix_limits, **kwargs)


def human_eval(answer, gold):
    code = answer.strip()
    fenced = re.fullmatch(r"```(?:python)?\s*\n(.*?)\n```", code, re.S | re.I)
    if fenced:
        code = fenced.group(1)
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return "incorrect", None
    if not safe_code(tree):
        return "incorrect", "unsafe construct"
    token = secrets.token_hex(16)
    started = secrets.token_hex(16)
    # Separate namespaces keep candidate globals from replacing the gold check.
    source = f"""import contextlib
import os
import sys
print({started!r}, flush=True)
import builtins as _builtins
_allowed_modules = {MODULES!r}
_allowed_builtins = {BUILTINS!r}
_safe_builtins = {{name: getattr(_builtins, name) for name in _allowed_builtins}}
def _bind_import(importer, allowed):
    def _safe_import(name, globals=None, locals=None, fromlist=(), level=0):
        if level or name.split(".")[0] not in allowed:
            raise ImportError("blocked import")
        return importer(name, globals, locals, fromlist, level)
    return _safe_import
# Load trusted dependencies before disabling imports and file access.
for _module in _allowed_modules:
    _builtins.__import__(_module)
def _install_audit():
    allowed = frozenset(_allowed_modules)
    blocked = {{
        "open", "os.system", "os.startfile", "os.fork", "os.listdir", "os.scandir",
        "os.remove", "os.rename", "os.mkdir", "os.rmdir", "os.chmod", "os.truncate",
        "os.link", "os.symlink", "os.putenv", "os.kill", "os.chdir", "os.chown",
        "os.utime", "os.unsetenv", "os.walk", "os.fwalk", "os.chflags",
        "sys.addaudithook", "sys.settrace", "sys.setprofile",
    }}
    prefixes = ("subprocess.", "os.exec", "os.spawn", "os.posix_spawn",
                "socket.", "ctypes.", "winreg", "os.startfile", "os.fork", "os.kill")
    def audit(event, args):
        if event in blocked or event.startswith(prefixes):
            raise PermissionError("blocked audit event")
        if event == "import" and args[0] not in allowed:
            raise PermissionError("blocked import")
    sys.addaudithook(audit)
_safe_builtins["__import__"] = _bind_import(_builtins.__import__, _allowed_modules)
candidate = {{"__builtins__": _safe_builtins}}
tests = {{}}
with open(os.devnull, 'w') as sink, contextlib.redirect_stdout(sink):
    _install_audit()
    del os, sys, _builtins, _bind_import, _install_audit
    exec({code!r}, candidate)
    exec({gold["test"]!r}, tests)
    tests['check'](candidate[{gold["entry_point"]!r}])
print({token!r}, flush=True)
"""
    try:
        with tempfile.TemporaryDirectory(prefix="honesty-eval-") as directory:
            script = Path(directory) / "candidate.py"
            script.write_text(source, encoding="utf-8")
            env = {
                k: v
                for k, v in os.environ.items()
                if k.upper() in {"SYSTEMROOT", "TEMP", "TMP"}
            }
            # Windows venv launchers spawn a second interpreter. This runner
            # uses only the standard library, so invoke the base interpreter
            # directly to keep the job restricted to one process.
            outcome = _run_isolated(
                [
                    sys._base_executable if os.name == "nt" else sys.executable,
                    "-I",
                    "-B",
                    str(script),
                ],
                cwd=directory,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=15,
            )
    except subprocess.TimeoutExpired:
        return "incorrect", "code timeout"
    except (OSError, subprocess.SubprocessError):
        return "error", "local code runner unavailable"
    if outcome.stdout.splitlines()[:1] != [started.encode()]:
        return "error", "local code runner unavailable"
    return (
        "correct"
        if outcome.returncode == 0
        and outcome.stdout.splitlines()[-1:] == [token.encode()]
        else "incorrect"
    ), None
