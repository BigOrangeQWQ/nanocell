"""Python stdlib `tempfile` implementation backed by Nanocell VFS and `os.urandom`."""

import io as _io
import os as _os

__all__ = [
    "NamedTemporaryFile",
    "SpooledTemporaryFile",
    "TMP_MAX",
    "TemporaryDirectory",
    "TemporaryFile",
    "gettempdir",
    "gettempdirb",
    "gettempprefix",
    "gettempprefixb",
    "mkdtemp",
    "mkstemp",
    "mktemp",
    "template",
    "tempdir",
]

TMP_MAX = 10000
template = "tmp"
tempdir = None
_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789_"
_NEXT_FD = 1000


def _random_name(length=8):
    raw = _os.urandom(length)
    chars_len = len(_CHARS)
    return "".join(_CHARS[b % chars_len] for b in raw)


def gettempprefix():
    return template


def gettempprefixb():
    return template.encode("ascii")


def gettempdir():
    global tempdir
    if tempdir is not None:
        return tempdir
    for env_key in ("TMPDIR", "TEMP", "TMP"):
        val = _os.getenv(env_key)
        if val:
            try:
                _os.makedirs(val, exist_ok=True)
                return val
            except OSError:
                pass
    default_dir = "/tmp"
    try:
        _os.makedirs(default_dir, exist_ok=True)
    except OSError:
        pass
    return default_dir


def gettempdirb():
    return gettempdir().encode("utf-8")


def _resolve_dir_prefix_suffix(suffix, prefix, dir):
    if prefix is None:
        prefix = template
    if suffix is None:
        suffix = ""
    if dir is None:
        dir = gettempdir()
    else:
        dir = _os.fspath(dir)
    if isinstance(dir, bytes):
        dir = dir.decode("utf-8")
    if isinstance(prefix, bytes):
        prefix = prefix.decode("utf-8")
    if isinstance(suffix, bytes):
        suffix = suffix.decode("utf-8")
    try:
        _os.makedirs(dir, exist_ok=True)
    except OSError:
        pass
    return suffix, prefix, dir


def _create_exclusive_file(suffix=None, prefix=None, dir=None):
    suffix, prefix, base_dir = _resolve_dir_prefix_suffix(suffix, prefix, dir)
    for _ in range(TMP_MAX):
        name = f"{prefix}{_random_name(8)}{suffix}"
        full_path = _os.path.join(base_dir, name)
        if _os.path.exists(full_path):
            continue
        fh = open(full_path, "wb")
        fh.close()
        return full_path
    raise FileExistsError("No usable temporary file name found")


def mktemp(suffix="", prefix=template, dir=None):
    suffix, prefix, base_dir = _resolve_dir_prefix_suffix(suffix, prefix, dir)
    return _os.path.join(base_dir, f"{prefix}{_random_name(8)}{suffix}")


def mkstemp(suffix=None, prefix=None, dir=None, text=False):
    global _NEXT_FD
    full_path = _create_exclusive_file(suffix=suffix, prefix=prefix, dir=dir)
    fd = _NEXT_FD
    _NEXT_FD += 1
    return (fd, full_path)


def mkdtemp(suffix=None, prefix=None, dir=None):
    suffix, prefix, base_dir = _resolve_dir_prefix_suffix(suffix, prefix, dir)
    for _ in range(TMP_MAX):
        name = f"{prefix}{_random_name(8)}{suffix}"
        full_path = _os.path.join(base_dir, name)
        try:
            _os.mkdir(full_path)
            return full_path
        except FileExistsError:
            continue
    raise FileExistsError("No usable temporary directory name found")


class _TemporaryFileWrapper:
    def __init__(self, file_obj, name, delete=True, delete_on_close=True):
        self.file = file_obj
        self.name = name
        self.delete = delete
        self._delete_on_close = delete_on_close
        self.closed = False
        self._unlinked = False

    def _unlink(self):
        if self.delete and not self._unlinked:
            self._unlinked = True
            try:
                _os.unlink(self.name)
            except OSError:
                pass

    def read(self, size=-1):
        if size is None or size < 0:
            return self.file.read()
        return self.file.read(size)

    def readline(self, size=-1):
        if size is None or size < 0:
            return self.file.readline()
        return self.file.readline(size)

    def readlines(self):
        return self.file.readlines()

    def write(self, data):
        return self.file.write(data)

    def writelines(self, lines):
        return self.file.writelines(lines)

    def seek(self, offset, whence=0):
        return self.file.seek(offset, whence)

    def tell(self):
        return self.file.tell()

    def flush(self):
        try:
            self.file.flush()
        except AttributeError:
            pass

    def truncate(self, size=None):
        if size is None:
            return self.file.truncate()
        return self.file.truncate(size)

    def close(self):
        if not self.closed:
            self.closed = True
            try:
                self.file.close()
            finally:
                if self._delete_on_close:
                    self._unlink()

    def __iter__(self):
        return iter(self.file)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()
        self._unlink()
        return False


class _VfsReadWriteFile:
    """Read+write file wrapper syncing an in-memory buffer to a real VFS path (for '+' modes)."""

    def __init__(self, path, mode):
        self._path = path
        self._mode = mode
        self._is_binary = "b" in mode
        self.closed = False
        initial = b"" if self._is_binary else ""
        if ("r" in mode or "a" in mode) and _os.path.exists(path):
            with open(path, "rb" if self._is_binary else "r") as f:
                initial = f.read()
        else:
            with open(path, "wb" if self._is_binary else "w") as f:
                f.write(initial)
        self._buf = _io.BytesIO(initial) if self._is_binary else _io.StringIO(initial)
        self._dirty = False
        if "a" in mode:
            self._buf.seek(0, _io.SEEK_END)

    def _sync(self):
        if not self.closed and self._dirty:
            with open(self._path, "wb" if self._is_binary else "w") as f:
                f.write(self._buf.getvalue())
            self._dirty = False

    def read(self, size=-1):
        return self._buf.read(size)

    def readline(self, size=-1):
        return self._buf.readline(size)

    def readlines(self, hint=-1):
        return self._buf.readlines(hint)

    def write(self, data):
        n = self._buf.write(data)
        self._dirty = True
        self._sync()
        return n

    def writelines(self, lines):
        for line in lines:
            self._buf.write(line)
        self._dirty = True
        self._sync()

    def seek(self, offset, whence=0):
        return self._buf.seek(offset, whence)

    def tell(self):
        return self._buf.tell()

    def truncate(self, size=None):
        res = self._buf.truncate(size)
        self._dirty = True
        self._sync()
        return res

    def flush(self):
        self._sync()

    def close(self):
        if not self.closed:
            self._sync()
            self._buf.close()
            self.closed = True

    def __iter__(self):
        return iter(self._buf)


def _open_temp_file(path, mode):
    if "+" in mode:
        return _VfsReadWriteFile(path, mode)
    return open(path, mode)


def NamedTemporaryFile(
    mode="w+b",
    buffering=-1,
    encoding=None,
    newline=None,
    suffix=None,
    prefix=None,
    dir=None,
    delete=True,
    *,
    errors=None,
    delete_on_close=True,
):
    path = _create_exclusive_file(suffix=suffix, prefix=prefix, dir=dir)
    fh = _open_temp_file(path, mode)
    return _TemporaryFileWrapper(fh, path, delete=delete, delete_on_close=delete_on_close)


def TemporaryFile(
    mode="w+b",
    buffering=-1,
    encoding=None,
    newline=None,
    suffix=None,
    prefix=None,
    dir=None,
    *,
    errors=None,
):
    return NamedTemporaryFile(
        mode=mode,
        buffering=buffering,
        encoding=encoding,
        newline=newline,
        suffix=suffix,
        prefix=prefix,
        dir=dir,
        delete=True,
        errors=errors,
        delete_on_close=True,
    )


class SpooledTemporaryFile:
    """In-memory temporary file that spills to a VFS file once `max_size` is exceeded."""

    def __init__(
        self,
        max_size=0,
        mode="w+b",
        buffering=-1,
        encoding=None,
        newline=None,
        suffix=None,
        prefix=None,
        dir=None,
        *,
        errors=None,
    ):
        self._max_size = max_size
        self._mode = mode
        self._suffix = suffix
        self._prefix = prefix
        self._dir = dir
        self._rolled = False
        self._is_binary = "b" in mode
        self._file = _io.BytesIO() if self._is_binary else _io.StringIO()
        self.closed = False

    def _check_rollover(self):
        if self._rolled or self._max_size <= 0:
            return
        pos = self._file.tell()
        size = len(self._file.getvalue())
        if size > self._max_size or pos > self._max_size:
            self.rollover()

    def rollover(self):
        if self._rolled:
            return
        data = self._file.getvalue()
        pos = self._file.tell()
        new_file = TemporaryFile(
            mode=self._mode,
            suffix=self._suffix,
            prefix=self._prefix,
            dir=self._dir,
        )
        if data:
            new_file.write(data)
        new_file.seek(pos)
        self._file.close()
        self._file = new_file
        self._rolled = True

    def write(self, data):
        n = self._file.write(data)
        self._check_rollover()
        return n

    def writelines(self, lines):
        self._file.writelines(lines)
        self._check_rollover()

    def read(self, size=-1):
        return self._file.read(size)

    def readline(self, size=-1):
        return self._file.readline(size)

    def readlines(self):
        return self._file.readlines()

    def seek(self, offset, whence=0):
        return self._file.seek(offset, whence)

    def tell(self):
        return self._file.tell()

    def flush(self):
        self._file.flush()

    def truncate(self, size=None):
        if size is not None and self._max_size > 0 and size > self._max_size:
            self.rollover()
        return self._file.truncate(size)

    def close(self):
        if not self.closed:
            self.closed = True
            self._file.close()

    def __iter__(self):
        return iter(self._file)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()
        return False


def _rmtree(path, ignore_errors=False):
    try:
        entries = _os.listdir(path)
    except OSError:
        if ignore_errors:
            return
        raise
    for entry in entries:
        child = _os.path.join(path, entry)
        try:
            if _os.path.isdir(child) and not _os.path.islink(child):
                _rmtree(child, ignore_errors=ignore_errors)
            else:
                _os.unlink(child)
        except OSError:
            if not ignore_errors:
                raise
    try:
        _os.rmdir(path)
    except OSError:
        if not ignore_errors:
            raise


class TemporaryDirectory:
    """Create and return a temporary directory that is automatically cleaned up."""

    def __init__(self, suffix=None, prefix=None, dir=None, ignore_cleanup_errors=False, *, delete=True):
        self.name = mkdtemp(suffix=suffix, prefix=prefix, dir=dir)
        self._ignore_cleanup_errors = ignore_cleanup_errors
        self._delete = delete
        self._cleaned = False

    def cleanup(self):
        if not self._cleaned:
            self._cleaned = True
            if _os.path.exists(self.name):
                _rmtree(self.name, ignore_errors=self._ignore_cleanup_errors)

    def __repr__(self):
        return f"<TemporaryDirectory {self.name!r}>"

    def __enter__(self):
        return self.name

    def __exit__(self, exc_type, exc_val, exc_tb):
        if self._delete:
            self.cleanup()
        return False
