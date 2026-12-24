"""Python stdlib `subprocess` implementation executing strictly inside Nanocell's Core Sandbox."""

import io as _io
import json as _json
import os as _os
import sys as _sys

import _nanocell_subprocess as _subproc

__all__ = [
    "CalledProcessError",
    "CompletedProcess",
    "DEVNULL",
    "PIPE",
    "Popen",
    "STDOUT",
    "SubprocessError",
    "TimeoutExpired",
    "call",
    "check_call",
    "check_output",
    "getoutput",
    "getstatusoutput",
    "list2cmdline",
    "run",
]

PIPE = -1
STDOUT = -2
DEVNULL = -3

SubprocessError = OSError
CalledProcessError = OSError
TimeoutExpired = TimeoutError


def _write_stream(stream, data, is_text):
    if stream is None:
        return
    if stream is _sys.stdout or stream is _sys.stderr:
        text = data if is_text else data.decode("utf-8", "replace")
        print(text, end="", file=stream)
    else:
        if is_text:
            stream.write(data if isinstance(data, str) else data.decode("utf-8", "replace"))
        else:
            stream.write(data if isinstance(data, bytes) else data.encode("utf-8"))


def _make_called_process_error(returncode, cmd, output=None, stderr=None):
    return CalledProcessError(f"Command {cmd!r} returned non-zero exit status {returncode}.")


def _make_timeout_expired(cmd, timeout, output=None, stderr=None):
    return TimeoutExpired(f"Command {cmd!r} timed out after {timeout} seconds")


def list2cmdline(seq):
    """Translate a sequence of arguments into a command line string."""
    result = []
    for arg in seq:
        s = str(arg)
        needquote = (" " in s) or ("\t" in s) or not s
        if result:
            result.append(" ")
        if needquote:
            result.append('"')
        bs_buf = []
        for c in s:
            if c == "\\":
                bs_buf.append(c)
            elif c == '"':
                result.append("\\" * (len(bs_buf) * 2))
                bs_buf = []
                result.append('\\"')
            else:
                if bs_buf:
                    result.extend(bs_buf)
                    bs_buf = []
                result.append(c)
        if bs_buf:
            result.extend(bs_buf)
        if needquote:
            result.extend(bs_buf)
            result.append('"')
    return "".join(result)


def _check_no_nul(val):
    if "\x00" in val:
        raise ValueError("embedded null byte")


def _normalize_args(args, shell, executable=None):
    if isinstance(args, bytes):
        args = args.decode("utf-8", "replace")
    if isinstance(args, str):
        _check_no_nul(args)
        return [args]
    arg_list = [_os.fspath(a) for a in args]
    out = [a.decode("utf-8", "replace") if isinstance(a, bytes) else str(a) for a in arg_list]
    if not out:
        raise ValueError("args must not be empty")
    if executable is not None and not shell:
        out[0] = str(_os.fspath(executable))
    for item in out:
        _check_no_nul(item)
    return out


def _normalize_env(env):
    if env is None:
        return dict(_os.environ)
    out = {}
    for k, v in env.items():
        ks = k.decode("utf-8", "replace") if isinstance(k, bytes) else str(k)
        vs = v.decode("utf-8", "replace") if isinstance(v, bytes) else str(v)
        _check_no_nul(ks)
        _check_no_nul(vs)
        out[ks] = vs
    return out


def _coerce_input_bytes(data, is_text, encoding, errors):
    if data is None:
        return b""
    if isinstance(data, bytes):
        return data
    if isinstance(data, str):
        enc = encoding or "utf-8"
        if enc.lower() in ("utf8", "utf-8"):
            enc = "utf-8"
        return data.encode(enc, errors or "strict")
    return bytes(data)


def _decode_output(raw_bytes, is_text, encoding, errors):
    if not is_text:
        return raw_bytes
    enc = encoding or "utf-8"
    if enc.lower() in ("utf8", "utf-8"):
        enc = "utf-8"
    elif enc.lower() in ("us-ascii", "ascii"):
        enc = "ascii"
    text = raw_bytes.decode(enc, errors or "replace")
    return text.replace("\r\n", "\n")


class CompletedProcess:
    """A process that has finished running."""

    def __init__(self, args, returncode, stdout=None, stderr=None):
        self.args = args
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr

    def __repr__(self):
        parts = [f"args={self.args!r}", f"returncode={self.returncode!r}"]
        if self.stdout is not None:
            parts.append(f"stdout={self.stdout!r}")
        if self.stderr is not None:
            parts.append(f"stderr={self.stderr!r}")
        return f"CompletedProcess({', '.join(parts)})"

    def check_returncode(self):
        if self.returncode:
            raise _make_called_process_error(
                self.returncode, self.args, self.stdout, self.stderr
            )


def _execute_raw(cmd_args, shell, cwd, env, stdin_bytes, timeout, merge_stderr):
    eff_cwd = _os.getcwd() if cwd is None else str(_os.fspath(cwd))
    _check_no_nul(eff_cwd)
    meta = {
        "args": cmd_args,
        "shell": bool(shell),
        "cwd": eff_cwd,
        "env": _normalize_env(env),
        "merge_stderr": bool(merge_stderr),
    }
    if timeout is not None:
        meta["timeout_ms"] = max(1, int(float(timeout) * 1000))
    res = _subproc.run(_json.dumps(meta), stdin_bytes)
    if not res.get("ok"):
        raise OSError(res.get("error") or "subprocess execution failed")
    if res.get("not_found"):
        target = res["not_found"]
        raise FileNotFoundError(f"[Errno 2] No such file or directory: '{target}'")
    if res.get("not_a_dir"):
        target = res["not_a_dir"]
        raise NotADirectoryError(f"[Errno 20] Not a directory: '{target}'")
    if res.get("permission_denied"):
        target = res["permission_denied"]
        raise PermissionError(f"[Errno 13] Permission denied: '{target}'")
    return res


_NEXT_PID = 2000


class _PopenStdinPipe:
    """Writable stdin pipe wrapper that triggers child execution upon close()."""

    def __init__(self, popen, is_text):
        self._popen = popen
        self._buf = _io.StringIO() if is_text else _io.BytesIO()
        self.closed = False

    def write(self, data):
        return self._buf.write(data)

    def writelines(self, lines):
        for line in lines:
            self._buf.write(line)

    def flush(self):
        self._buf.flush()

    def getvalue(self):
        return self._buf.getvalue()

    def readable(self):
        return False

    def writable(self):
        return True

    def close(self):
        if not self.closed:
            self._popen._captured_stdin = _coerce_input_bytes(
                self._buf.getvalue(),
                self._popen._is_text,
                self._popen._encoding,
                self._popen._errors,
            )
            self.closed = True
            self._buf.close()
            if not self._popen._executed and not self._popen._defer:
                self._popen._ensure_executed()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()
        return False


class _PopenOutputPipe:
    """Readable stdout/stderr pipe wrapper backed by lazy sandbox execution."""

    def __init__(self, popen, is_stderr):
        self._popen = popen
        self._is_stderr = is_stderr
        self.closed = False

    def _buf(self):
        if not self._popen._executed:
            self._popen._ensure_executed()
        return self._popen._stderr_buf if self._is_stderr else self._popen._stdout_buf

    def read(self, size=-1):
        if self.closed:
            return "" if self._popen._is_text else b""
        buf = self._buf()
        if size is None or size < 0:
            return buf.read()
        return buf.read(size)

    def readline(self, size=-1):
        if self.closed:
            return "" if self._popen._is_text else b""
        buf = self._buf()
        if size is None or size < 0:
            return buf.readline()
        return buf.readline(size)

    def readlines(self, hint=-1):
        if self.closed:
            return []
        buf = self._buf()
        if hint is None or hint < 0:
            return buf.readlines()
        return buf.readlines(hint)

    def readable(self):
        return True

    def writable(self):
        return False

    def close(self):
        if not self.closed:
            self.closed = True
            buf = self._popen._stderr_buf if self._is_stderr else self._popen._stdout_buf
            if buf is not None and not buf.closed:
                buf.close()

    def __iter__(self):
        return self

    def __next__(self):
        line = self.readline()
        if not line:
            raise StopIteration
        return line

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()
        return False


class Popen:
    """Execute a child program inside Nanocell's Core Sandbox."""

    def __init__(
        self,
        args,
        bufsize=-1,
        executable=None,
        stdin=None,
        stdout=None,
        stderr=None,
        preexec_fn=None,
        close_fds=True,
        shell=False,
        cwd=None,
        env=None,
        universal_newlines=None,
        startupinfo=None,
        creationflags=0,
        restore_signals=True,
        start_new_session=False,
        pass_fds=(),
        *,
        user=None,
        group=None,
        extra_groups=None,
        encoding=None,
        errors=None,
        text=None,
        umask=-1,
        pipesize=-1,
        process_group=None,
        _defer=False,
    ):
        global _NEXT_PID
        self.args = args
        self._cmd_args = _normalize_args(args, shell, executable=executable)
        self._shell = bool(shell)
        self._cwd = cwd
        self._env = env
        self._stdin_spec = stdin
        self._stdout_spec = stdout
        self._stderr_spec = stderr
        self._is_text = bool(text or universal_newlines or encoding is not None or errors is not None)
        self._encoding = encoding
        self._errors = errors
        self._defer = bool(_defer)
        self.pid = _NEXT_PID
        _NEXT_PID += 1
        self.returncode = None
        self._executed = False
        self._raw_stdout = b""
        self._raw_stderr = b""
        self._initial_stdin = b""
        self._captured_stdin = None
        self._stdout_buf = None
        self._stderr_buf = None

        if stdin == PIPE:
            self.stdin = _PopenStdinPipe(self, self._is_text)
        else:
            self.stdin = None
            if stdin is not None and stdin != DEVNULL:
                try:
                    raw_in = stdin.read()
                except AttributeError:
                    raw_in = None
                if raw_in is not None:
                    self._initial_stdin = _coerce_input_bytes(
                        raw_in, self._is_text, self._encoding, self._errors
                    )

        self.stdout = _PopenOutputPipe(self, False) if stdout == PIPE else None
        self.stderr = _PopenOutputPipe(self, True) if (stderr == PIPE and stderr != STDOUT) else None

        # When stdin is not PIPE and not deferred, run immediately so `.stdout`/`.stderr` are ready.
        if stdin != PIPE and not _defer:
            self._run_now(self._initial_stdin, timeout=None)

    def _collect_stdin_bytes(self):
        if self._captured_stdin is not None:
            return self._captured_stdin
        if self.stdin is not None and not self.stdin.closed:
            return _coerce_input_bytes(
                self.stdin.getvalue(), self._is_text, self._encoding, self._errors
            )
        return self._initial_stdin

    def _ensure_executed(self, timeout=None):
        if not self._executed:
            self._run_now(self._collect_stdin_bytes(), timeout=timeout)

    def _run_now(self, stdin_bytes, timeout=None):
        if self._executed:
            return
        merge_stderr = self._stderr_spec == STDOUT
        res = _execute_raw(
            self._cmd_args,
            self._shell,
            self._cwd,
            self._env,
            stdin_bytes,
            timeout,
            merge_stderr,
        )
        self._executed = True
        self._raw_stdout = res.get("stdout") or b""
        self._raw_stderr = res.get("stderr") or b""
        if res.get("timed_out"):
            self.returncode = -9
            out_val = _decode_output(self._raw_stdout, self._is_text, self._encoding, self._errors)
            err_val = _decode_output(self._raw_stderr, self._is_text, self._encoding, self._errors)
            raise _make_timeout_expired(self.args, timeout, out_val, err_val)
        self.returncode = int(res.get("returncode", 0))

        # Populate stdout destination
        out_data = _decode_output(self._raw_stdout, self._is_text, self._encoding, self._errors)
        if self._stdout_spec == PIPE:
            self._stdout_buf = _io.StringIO(out_data) if self._is_text else _io.BytesIO(out_data)
        elif self._stdout_spec == DEVNULL:
            self._stdout_buf = None
        elif self._stdout_spec is None:
            if out_data:
                _write_stream(_sys.stdout, out_data, self._is_text)
        else:
            _write_stream(self._stdout_spec, out_data, self._is_text)

        # Populate stderr destination
        if not merge_stderr:
            err_data = _decode_output(self._raw_stderr, self._is_text, self._encoding, self._errors)
            if self._stderr_spec == PIPE:
                self._stderr_buf = _io.StringIO(err_data) if self._is_text else _io.BytesIO(err_data)
            elif self._stderr_spec == DEVNULL:
                self._stderr_buf = None
            elif self._stderr_spec is None:
                if err_data:
                    _write_stream(_sys.stderr, err_data, self._is_text)
            else:
                _write_stream(self._stderr_spec, err_data, self._is_text)

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        self._ensure_executed(timeout=timeout)
        return self.returncode

    def communicate(self, input=None, timeout=None):
        if not self._executed:
            if input is not None:
                in_bytes = _coerce_input_bytes(input, self._is_text, self._encoding, self._errors)
            else:
                in_bytes = self._collect_stdin_bytes()
            self._run_now(in_bytes, timeout=timeout)
        out_val = self.stdout.read() if self.stdout is not None else None
        err_val = self.stderr.read() if self.stderr is not None else None
        return (out_val, err_val)

    def send_signal(self, sig):
        pass

    def terminate(self):
        if self.returncode is None:
            self.returncode = -15

    def kill(self):
        if self.returncode is None:
            self.returncode = -9

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        if exc_type is None and not self._executed:
            self.wait()
        if self.stdout is not None and not self.stdout.closed:
            self.stdout.close()
        if self.stderr is not None and not self.stderr.closed:
            self.stderr.close()
        if self.stdin is not None and not self.stdin.closed:
            self.stdin.close()
        return False


def run(
    args,
    *,
    stdin=None,
    input=None,
    stdout=None,
    stderr=None,
    capture_output=False,
    shell=False,
    cwd=None,
    timeout=None,
    check=False,
    encoding=None,
    errors=None,
    text=None,
    env=None,
    universal_newlines=None,
    executable=None,
):
    """Run command with arguments inside Nanocell's Core Sandbox and return a CompletedProcess."""
    if input is not None:
        if stdin is not None:
            raise ValueError("stdin and input arguments may not both be used.")
        stdin = PIPE
    if capture_output:
        if stdout is not None or stderr is not None:
            raise ValueError("stdout and stderr arguments may not be used with capture_output.")
        stdout = PIPE
        stderr = PIPE

    with Popen(
        args,
        executable=executable,
        stdin=stdin,
        stdout=stdout,
        stderr=stderr,
        shell=shell,
        cwd=cwd,
        env=env,
        universal_newlines=universal_newlines,
        encoding=encoding,
        errors=errors,
        text=text,
        _defer=True,
    ) as process:
        out, err = process.communicate(input=input, timeout=timeout)
        retcode = process.poll()

    completed = CompletedProcess(args, retcode, out, err)
    if check:
        completed.check_returncode()
    return completed


def call(*popenargs, timeout=None, **kwargs):
    """Run command with arguments. Wait for command to complete, then return returncode."""
    with Popen(*popenargs, _defer=True, **kwargs) as p:
        return p.wait(timeout=timeout)


def check_call(*popenargs, **kwargs):
    """Run command with arguments. Wait for command to complete; raise CalledProcessError if non-zero."""
    retcode = call(*popenargs, **kwargs)
    if retcode:
        cmd = kwargs.get("args")
        if cmd is None and popenargs:
            cmd = popenargs[0]
        raise _make_called_process_error(retcode, cmd)
    return 0


def check_output(*popenargs, timeout=None, **kwargs):
    """Run command with arguments and return its output; raise CalledProcessError if non-zero."""
    if "stdout" in kwargs:
        raise ValueError("stdout argument not allowed, it will be overridden.")
    if "input" in kwargs and kwargs["input"] is None:
        kwargs = dict(kwargs)
        kwargs["input"] = "" if (kwargs.get("text") or kwargs.get("universal_newlines") or kwargs.get("encoding")) else b""
    return run(*popenargs, stdout=PIPE, timeout=timeout, check=True, **kwargs).stdout


def getstatusoutput(cmd, *, encoding=None, errors=None):
    """Return `(exitcode, output)` of executing `cmd` in a shell."""
    cp = run(
        cmd,
        shell=True,
        stdout=PIPE,
        stderr=STDOUT,
        text=True,
        encoding=encoding,
        errors=errors,
    )
    data = cp.stdout or ""
    if data.endswith("\n"):
        data = data[:-1]
    return (cp.returncode, data)


def getoutput(cmd, *, encoding=None, errors=None):
    """Return output (stdout or stderr) of executing `cmd` in a shell."""
    return getstatusoutput(cmd, encoding=encoding, errors=errors)[1]
