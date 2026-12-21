"""PyYAML-compatible YAML 1.2 module backed by Rust `serde_yaml_ng` (`_nanocell_yaml`)."""

import _nanocell_yaml

__all__ = [
    "BaseLoader",
    "FullLoader",
    "SafeLoader",
    "UnsafeLoader",
    "YAMLError",
    "dump",
    "dump_all",
    "load",
    "load_all",
    "safe_dump",
    "safe_dump_all",
    "safe_load",
    "safe_load_all",
]

YAMLError = ValueError


class BaseLoader:
    """Compatibility placeholder for PyYAML Loader classes."""


class SafeLoader(BaseLoader):
    """Compatibility placeholder for PyYAML SafeLoader."""


class FullLoader(SafeLoader):
    """Compatibility placeholder for PyYAML FullLoader."""


class UnsafeLoader(FullLoader):
    """Compatibility placeholder for PyYAML UnsafeLoader."""


def _read_stream(stream):
    if isinstance(stream, bytes):
        return stream.decode("utf-8")
    if isinstance(stream, str):
        return stream
    if hasattr(stream, "read"):
        data = stream.read()
        return data.decode("utf-8") if isinstance(data, bytes) else str(data)
    return str(stream)


def safe_load_all(stream):
    text = _read_stream(stream)
    if not text.strip():
        return []
    return _nanocell_yaml.parse_all(text)


def load_all(stream, Loader=None):
    _ = Loader
    return safe_load_all(stream)


def safe_load(stream):
    docs = safe_load_all(stream)
    if not docs:
        return None
    return docs[0]


def load(stream, Loader=None):
    _ = Loader
    return safe_load(stream)


def safe_dump(data, stream=None, **kwargs):
    _ = kwargs
    rendered = _nanocell_yaml.dump(data)
    if stream is not None and hasattr(stream, "write"):
        stream.write(rendered)
        return None
    return rendered


def dump(data, stream=None, **kwargs):
    return safe_dump(data, stream=stream, **kwargs)


def safe_dump_all(documents, stream=None, **kwargs):
    _ = kwargs
    parts = [_nanocell_yaml.dump(doc) for doc in documents]
    rendered = "---\n".join(parts)
    if stream is not None and hasattr(stream, "write"):
        stream.write(rendered)
        return None
    return rendered


def dump_all(documents, stream=None, **kwargs):
    return safe_dump_all(documents, stream=stream, **kwargs)
