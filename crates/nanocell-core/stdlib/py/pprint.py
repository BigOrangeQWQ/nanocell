"""Python stdlib `pprint` pretty-printer for Python data structures."""

__all__ = ["PrettyPrinter", "pformat", "pprint"]


class PrettyPrinter:
    def __init__(self, indent=1, width=80, depth=None, stream=None, compact=False, sort_dicts=True):
        self._indent = max(1, int(indent))
        self._width = max(1, int(width))
        self._depth = depth
        self._stream = stream
        self._compact = compact
        self._sort_dicts = sort_dicts

    def pformat(self, obj):
        return self._format(obj, 0, set())

    def pprint(self, obj):
        text = self.pformat(obj)
        if self._stream is not None and hasattr(self._stream, "write"):
            self._stream.write(text + "\n")
        else:
            print(text)

    def _format(self, obj, level, seen):
        if self._depth is not None and level >= self._depth:
            if isinstance(obj, dict):
                return "{...}"
            if isinstance(obj, list):
                return "[...]"
            if isinstance(obj, tuple):
                return "(...)"
            if isinstance(obj, set):
                return "{...}"

        single = repr(obj)
        if len(single) + level * self._indent <= self._width:
            if isinstance(obj, dict) and self._sort_dicts and len(obj) > 1:
                items = sorted(obj.items(), key=lambda kv: repr(kv[0]))
                single = "{" + ", ".join(f"{k!r}: {v!r}" for k, v in items) + "}"
            if len(single) + level * self._indent <= self._width:
                return single

        obj_id = id(obj)
        if isinstance(obj, (dict, list, tuple, set)):
            if obj_id in seen:
                return "<Recursion>"
            seen.add(obj_id)

        try:
            pad = " " * ((level + 1) * self._indent)
            close_pad = " " * (level * self._indent)
            if isinstance(obj, dict):
                if not obj:
                    return "{}"
                items = list(obj.items())
                if self._sort_dicts:
                    items.sort(key=lambda kv: repr(kv[0]))
                lines = [f"{pad}{k!r}: {self._format(v, level + 1, seen)}" for k, v in items]
                return "{\n" + ",\n".join(lines) + "\n" + close_pad + "}"
            if isinstance(obj, list):
                if not obj:
                    return "[]"
                lines = [f"{pad}{self._format(v, level + 1, seen)}" for v in obj]
                return "[\n" + ",\n".join(lines) + f"\n{close_pad}]"
            if isinstance(obj, tuple):
                if not obj:
                    return "()"
                if len(obj) == 1:
                    return f"({self._format(obj[0], level + 1, seen)},)"
                lines = [f"{pad}{self._format(v, level + 1, seen)}" for v in obj]
                return "(\n" + ",\n".join(lines) + f"\n{close_pad})"
            if isinstance(obj, set):
                if not obj:
                    return "set()"
                lines = [f"{pad}{self._format(v, level + 1, seen)}" for v in obj]
                return "{\n" + ",\n".join(lines) + "\n" + close_pad + "}"
            return single
        finally:
            if isinstance(obj, (dict, list, tuple, set)):
                seen.discard(obj_id)


def pformat(obj, indent=1, width=80, depth=None, *, compact=False, sort_dicts=True):
    return PrettyPrinter(
        indent=indent,
        width=width,
        depth=depth,
        compact=compact,
        sort_dicts=sort_dicts,
    ).pformat(obj)


def pprint(obj, stream=None, indent=1, width=80, depth=None, *, compact=False, sort_dicts=True):
    PrettyPrinter(
        indent=indent,
        width=width,
        depth=depth,
        stream=stream,
        compact=compact,
        sort_dicts=sort_dicts,
    ).pprint(obj)
