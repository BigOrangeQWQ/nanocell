"""Python stdlib `operator` standard operators as functions."""

__all__ = [
    "abs",
    "add",
    "and_",
    "attrgetter",
    "concat",
    "contains",
    "delitem",
    "eq",
    "floordiv",
    "ge",
    "getitem",
    "gt",
    "inv",
    "invert",
    "is_",
    "is_not",
    "itemgetter",
    "le",
    "lshift",
    "lt",
    "methodcaller",
    "mod",
    "mul",
    "ne",
    "neg",
    "not_",
    "or_",
    "pos",
    "pow",
    "rshift",
    "setitem",
    "sub",
    "truediv",
    "truth",
    "xor",
]

_builtin_abs = abs


def add(a, b):
    return a + b


def sub(a, b):
    return a - b


def mul(a, b):
    return a * b


def truediv(a, b):
    return a / b


def floordiv(a, b):
    return a // b


def mod(a, b):
    return a % b


def pow(a, b):
    return a**b


def neg(a):
    return -a


def pos(a):
    return +a


def abs(a):
    return _builtin_abs(a)


def eq(a, b):
    return a == b


def ne(a, b):
    return a != b


def lt(a, b):
    return a < b


def le(a, b):
    return a <= b


def gt(a, b):
    return a > b


def ge(a, b):
    return a >= b


def not_(a):
    return not a


def truth(a):
    return bool(a)


def is_(a, b):
    return a is b


def is_not(a, b):
    return a is not b


def and_(a, b):
    return a & b


def or_(a, b):
    return a | b


def xor(a, b):
    return a ^ b


def inv(a):
    return ~a


invert = inv


def lshift(a, b):
    return a << b


def rshift(a, b):
    return a >> b


def concat(a, b):
    return a + b


def contains(a, b):
    return b in a


def getitem(a, b):
    return a[b]


def setitem(a, b, c):
    a[b] = c


def delitem(a, b):
    a.pop(b)


def itemgetter(*items):
    if len(items) == 1:
        item = items[0]

        def _get_one(obj):
            return obj[item]

        return _get_one

    def _get_many(obj):
        return tuple(obj[item] for item in items)

    return _get_many


def _resolve_attr(obj, dotted):
    cur = obj
    for name in dotted.split("."):
        cur = getattr(cur, name)
    return cur


def attrgetter(*attrs):
    if len(attrs) == 1:
        attr = attrs[0]

        def _get_one(obj):
            return _resolve_attr(obj, attr)

        return _get_one

    def _get_many(obj):
        return tuple(_resolve_attr(obj, attr) for attr in attrs)

    return _get_many


def methodcaller(name, *args, **kwargs):
    def _call(obj):
        return getattr(obj, name)(*args, **kwargs)

    return _call
