"""Python stdlib `logging.handlers` implementation for Nanocell's Monty runtime."""

import logging as _logging
import os as _os
import time as _time

__all__ = [
    "BaseRotatingHandler",
    "BufferingHandler",
    "MemoryHandler",
    "QueueHandler",
    "RotatingFileHandler",
    "TimedRotatingFileHandler",
]


class BaseRotatingHandler(_logging.FileHandler):
    """Base class for handlers that rotate log files at a certain point."""

    def __init__(self, filename, mode, encoding=None, delay=False, errors=None):
        _logging.FileHandler.__init__(self, filename, mode=mode, encoding=encoding, delay=delay, errors=errors)
        self.mode = mode
        self.encoding = encoding
        self.errors = errors
        self.namer = None
        self.rotator = None

    def emit(self, record):
        if self.shouldRollover(record):
            self.doRollover()
        _logging.FileHandler.emit(self, record)

    def shouldRollover(self, record):
        return False

    def doRollover(self):
        pass

    def rotation_filename(self, default_name):
        if self.namer is None:
            return default_name
        return self.namer(default_name)

    def rotate(self, source, dest):
        if self.rotator is not None:
            self.rotator(source, dest)
        elif _os.path.exists(source):
            _os.replace(source, dest)


class RotatingFileHandler(BaseRotatingHandler):
    """Handler for logging to a set of files, switching when size exceeds `maxBytes`."""

    def __init__(self, filename, mode="a", maxBytes=0, backupCount=0, encoding=None, delay=False, errors=None):
        if maxBytes > 0:
            mode = "a"
        BaseRotatingHandler.__init__(self, filename, mode, encoding=encoding, delay=delay, errors=errors)
        self.maxBytes = maxBytes
        self.backupCount = backupCount

    def doRollover(self):
        if self.stream is not None:
            self.stream.close()
            self.stream = None
        if self.backupCount > 0:
            for i in range(self.backupCount - 1, 0, -1):
                sfn = self.rotation_filename(f"{self.baseFilename}.{i}")
                dfn = self.rotation_filename(f"{self.baseFilename}.{i + 1}")
                if _os.path.exists(sfn):
                    if _os.path.exists(dfn):
                        _os.remove(dfn)
                    _os.rename(sfn, dfn)
            dfn = self.rotation_filename(f"{self.baseFilename}.1")
            if _os.path.exists(dfn):
                _os.remove(dfn)
            self.rotate(self.baseFilename, dfn)
        if not self.delay:
            self.stream = self._open()

    def shouldRollover(self, record):
        if self.maxBytes <= 0:
            return False
        if self.stream is None:
            self.stream = self._open()
        msg = self.format(record) + self.terminator
        try:
            cur_size = _os.stat(self.baseFilename).st_size
        except OSError:
            cur_size = 0
        return cur_size + len(msg.encode("utf-8")) >= self.maxBytes


class TimedRotatingFileHandler(BaseRotatingHandler):
    """Handler for logging to a file, rotating the log file at timed intervals."""

    def __init__(self, filename, when="h", interval=1, backupCount=0, encoding=None, delay=False, utc=False, atTime=None, errors=None):
        BaseRotatingHandler.__init__(self, filename, "a", encoding=encoding, delay=delay, errors=errors)
        self.when = when.upper()
        self.backupCount = backupCount
        self.utc = utc
        self.atTime = atTime

        if self.when == "S":
            self.interval = 1
            self.suffix = "%Y-%m-%d_%H-%M-%S"
        elif self.when == "M":
            self.interval = 60
            self.suffix = "%Y-%m-%d_%H-%M"
        elif self.when == "H":
            self.interval = 60 * 60
            self.suffix = "%Y-%m-%d_%H"
        elif self.when == "D" or self.when == "MIDNIGHT":
            self.interval = 60 * 60 * 24
            self.suffix = "%Y-%m-%d"
        elif self.when.startswith("W") and len(self.when) == 2 and self.when[1] in "0123456":
            self.interval = 60 * 60 * 24 * 7
            self.suffix = "%Y-%m-%d"
        else:
            raise ValueError(f"Invalid rollover interval specified: {self.when}")

        self.interval = self.interval * interval
        if _os.path.exists(self.baseFilename):
            t = int(_os.stat(self.baseFilename).st_mtime)
        else:
            t = int(_time.time())
        self.rolloverAt = self.computeRollover(t)

    def computeRollover(self, currentTime):
        result = currentTime + self.interval
        if self.when == "MIDNIGHT":
            t = _time.gmtime(currentTime) if self.utc else _time.localtime(currentTime)
            secs_today = t.tm_hour * 3600 + t.tm_min * 60 + t.tm_sec
            result = currentTime + (86400 - secs_today)
        return result

    def shouldRollover(self, record):
        return int(_time.time()) >= self.rolloverAt

    def getFilesToDelete(self):
        dir_name, base_name = _os.path.split(self.baseFilename)
        if not dir_name:
            dir_name = "."
        prefix = base_name + "."
        try:
            file_names = _os.listdir(dir_name)
        except OSError:
            return []
        matched = []
        for fn in file_names:
            if fn.startswith(prefix) and len(fn) > len(prefix):
                matched.append(_os.path.join(dir_name, fn))
        if len(matched) < self.backupCount:
            return []
        matched.sort()
        return matched[: len(matched) - self.backupCount]

    def doRollover(self):
        if self.stream is not None:
            self.stream.close()
            self.stream = None
        current_time = int(_time.time())
        t = self.rolloverAt - self.interval
        time_tuple = _time.gmtime(t) if self.utc else _time.localtime(t)
        dfn = self.rotation_filename(self.baseFilename + "." + _time.strftime(self.suffix, time_tuple))
        if _os.path.exists(dfn):
            _os.remove(dfn)
        self.rotate(self.baseFilename, dfn)
        if self.backupCount > 0:
            for s in self.getFilesToDelete():
                try:
                    _os.remove(s)
                except OSError:
                    pass
        if not self.delay:
            self.stream = self._open()
        new_rollover = self.computeRollover(current_time)
        while new_rollover <= current_time:
            new_rollover += self.interval
        self.rolloverAt = new_rollover


class BufferingHandler(_logging.Handler):
    """A handler class which buffers logging records in memory."""

    def __init__(self, capacity):
        _logging.Handler.__init__(self)
        self.capacity = capacity
        self.buffer = []

    def shouldFlush(self, record):
        return len(self.buffer) >= self.capacity

    def emit(self, record):
        self.buffer.append(record)
        if self.shouldFlush(record):
            self.flush()

    def flush(self):
        self.buffer.clear()

    def close(self):
        try:
            self.flush()
        finally:
            _logging.Handler.close(self)


class MemoryHandler(BufferingHandler):
    """A handler class which buffers records in memory, flushing to a target handler."""

    def __init__(self, capacity, flushLevel=_logging.ERROR, target=None, flushOnClose=True):
        BufferingHandler.__init__(self, capacity)
        self.flushLevel = _logging._checkLevel(flushLevel)
        self.target = target
        self.flushOnClose = flushOnClose

    def shouldFlush(self, record):
        return len(self.buffer) >= self.capacity or record.levelno >= self.flushLevel

    def setTarget(self, target):
        self.target = target

    def flush(self):
        if self.target is not None:
            for record in self.buffer:
                self.target.handle(record)
            self.buffer.clear()

    def close(self):
        try:
            if self.flushOnClose:
                self.flush()
        finally:
            self.target = None
            BufferingHandler.close(self)


class QueueHandler(_logging.Handler):
    """This handler sends events to a list/queue-like object with `.put_nowait` or `.append`."""

    def __init__(self, queue):
        _logging.Handler.__init__(self)
        self.queue = queue

    def enqueue(self, record):
        try:
            self.queue.put_nowait(record)
        except AttributeError:
            self.queue.append(record)

    def emit(self, record):
        self.enqueue(record)
