"""Python stdlib `enum` implementation for Nanocell's Monty runtime."""

__all__ = [
    "CONFORM",
    "CONTINUOUS",
    "EJECT",
    "Enum",
    "EnumCheck",
    "EnumMeta",
    "EnumType",
    "Flag",
    "FlagBoundary",
    "IntEnum",
    "IntFlag",
    "KEEP",
    "NAMED_FLAGS",
    "ReprEnum",
    "STRICT",
    "StrEnum",
    "UNIQUE",
    "auto",
    "global_enum",
    "member",
    "nonmember",
    "show_flag_values",
    "unique",
    "verify",
]

_builtin_isinstance = isinstance
_builtin_issubclass = issubclass
_builtin_type = type


class _AutoValue:
    def __init__(self, value=None):
        self.value = value

    def __or__(self, other):
        return _AutoCombo("|", self, other)

    def __ror__(self, other):
        return _AutoCombo("|", other, self)

    def __and__(self, other):
        return _AutoCombo("&", self, other)

    def __xor__(self, other):
        return _AutoCombo("^", self, other)


class _AutoCombo:
    def __init__(self, op, left, right):
        self.op = op
        self.left = left
        self.right = right

    def __or__(self, other):
        return _AutoCombo("|", self, other)


def auto():
    """Instances are replaced with an appropriate value for Enum members."""
    return _AutoValue()


class member:
    """Wrap an object to force it to become an Enum member."""

    def __init__(self, value):
        self.value = value


class nonmember:
    """Wrap an object to prevent it from becoming an Enum member."""

    def __init__(self, value):
        self.value = value


class _EnumBase:
    """Base class for all Enum member instances."""

    def __init__(self, *args, **kwargs):
        pass

    def _generate_next_value_(name, start, count, last_values):
        for v in reversed(last_values):
            if _builtin_isinstance(v, int) and not _builtin_isinstance(v, bool):
                return v + 1
        return start

    def __repr__(self):
        return f"<{self._enum_type_.__name__}.{self.name}: {self.value!r}>"

    def __str__(self):
        return f"{self._enum_type_.__name__}.{self.name}"

    def __eq__(self, other):
        return self is other

    def __hash__(self):
        return hash((self._enum_type_.__name__, self.name, self.value))


class _ReprEnumBase(_EnumBase):
    pass


class _IntEnumBase(_ReprEnumBase):
    def _coerce_value(value):
        if _builtin_isinstance(value, _IntEnumBase):
            return value.value
        return int(value)

    def _other_int(other):
        if _builtin_isinstance(other, _IntEnumBase):
            return other.value
        if _builtin_isinstance(other, int):
            return other
        return None

    def __str__(self):
        return str(self.value)

    def __int__(self):
        return int(self.value)

    def __index__(self):
        return int(self.value)

    def __float__(self):
        return float(self.value)

    def __bool__(self):
        return bool(self.value)

    def __hash__(self):
        return hash(self.value)

    def __eq__(self, other):
        ov = _IntEnumBase._other_int(other)
        if ov is None:
            return False
        return self.value == ov

    def __lt__(self, other):
        ov = _IntEnumBase._other_int(other)
        if ov is None:
            return NotImplemented
        return self.value < ov

    def __le__(self, other):
        ov = _IntEnumBase._other_int(other)
        if ov is None:
            return NotImplemented
        return self.value <= ov

    def __gt__(self, other):
        ov = _IntEnumBase._other_int(other)
        if ov is None:
            return NotImplemented
        return self.value > ov

    def __ge__(self, other):
        ov = _IntEnumBase._other_int(other)
        if ov is None:
            return NotImplemented
        return self.value >= ov

    def __add__(self, other):
        ov = _IntEnumBase._other_int(other)
        return self.value + ov if ov is not None else NotImplemented

    def __radd__(self, other):
        ov = _IntEnumBase._other_int(other)
        return ov + self.value if ov is not None else NotImplemented

    def __sub__(self, other):
        ov = _IntEnumBase._other_int(other)
        return self.value - ov if ov is not None else NotImplemented

    def __rsub__(self, other):
        ov = _IntEnumBase._other_int(other)
        return ov - self.value if ov is not None else NotImplemented

    def __mul__(self, other):
        ov = _IntEnumBase._other_int(other)
        return self.value * ov if ov is not None else NotImplemented

    def __rmul__(self, other):
        ov = _IntEnumBase._other_int(other)
        return ov * self.value if ov is not None else NotImplemented

    def __and__(self, other):
        ov = _IntEnumBase._other_int(other)
        return self.value & ov if ov is not None else NotImplemented

    def __rand__(self, other):
        ov = _IntEnumBase._other_int(other)
        return ov & self.value if ov is not None else NotImplemented

    def __or__(self, other):
        ov = _IntEnumBase._other_int(other)
        return self.value | ov if ov is not None else NotImplemented

    def __ror__(self, other):
        ov = _IntEnumBase._other_int(other)
        return ov | self.value if ov is not None else NotImplemented

    def __xor__(self, other):
        ov = _IntEnumBase._other_int(other)
        return self.value ^ ov if ov is not None else NotImplemented

    def __rxor__(self, other):
        ov = _IntEnumBase._other_int(other)
        return ov ^ self.value if ov is not None else NotImplemented

    def __invert__(self):
        return ~self.value

    def __neg__(self):
        return -self.value

    def __pos__(self):
        return +self.value

    def __abs__(self):
        return abs(self.value)

    def __format__(self, spec):
        return format(self.value, spec)


class _StrEnumBase(_ReprEnumBase):
    def _generate_next_value_(name, start, count, last_values):
        return name.lower()

    def _coerce_value(value):
        if _builtin_isinstance(value, _StrEnumBase):
            return value.value
        if not _builtin_isinstance(value, str):
            raise TypeError(f"{value!r} is not a string")
        return value

    def _other_str(other):
        if _builtin_isinstance(other, _StrEnumBase):
            return other.value
        if _builtin_isinstance(other, str):
            return other
        return None

    def __str__(self):
        return self.value

    def __bool__(self):
        return bool(self.value)

    def __hash__(self):
        return hash(self.value)

    def __eq__(self, other):
        ov = _StrEnumBase._other_str(other)
        if ov is None:
            return False
        return self.value == ov

    def __lt__(self, other):
        ov = _StrEnumBase._other_str(other)
        if ov is None:
            return NotImplemented
        return self.value < ov

    def __le__(self, other):
        ov = _StrEnumBase._other_str(other)
        if ov is None:
            return NotImplemented
        return self.value <= ov

    def __gt__(self, other):
        ov = _StrEnumBase._other_str(other)
        if ov is None:
            return NotImplemented
        return self.value > ov

    def __ge__(self, other):
        ov = _StrEnumBase._other_str(other)
        if ov is None:
            return NotImplemented
        return self.value >= ov

    def __add__(self, other):
        ov = _StrEnumBase._other_str(other)
        return self.value + ov if ov is not None else NotImplemented

    def __radd__(self, other):
        ov = _StrEnumBase._other_str(other)
        return ov + self.value if ov is not None else NotImplemented

    def __contains__(self, item):
        ov = _StrEnumBase._other_str(item)
        if ov is None:
            raise TypeError("in <StrEnum> requires string as left operand")
        return ov in self.value

    def __format__(self, spec):
        return format(self.value, spec)

    def __getitem__(self, key):
        return self.value[key]

    def __len__(self):
        return len(self.value)

    def lower(self):
        return self.value.lower()

    def upper(self):
        return self.value.upper()

    def title(self):
        return self.value.title()

    def capitalize(self):
        return self.value.capitalize()

    def swapcase(self):
        return self.value.swapcase()

    def casefold(self):
        return self.value.casefold()

    def strip(self, chars=None):
        return self.value.strip(chars)

    def lstrip(self, chars=None):
        return self.value.lstrip(chars)

    def rstrip(self, chars=None):
        return self.value.rstrip(chars)

    def startswith(self, prefix):
        return self.value.startswith(prefix)

    def endswith(self, suffix):
        return self.value.endswith(suffix)

    def removeprefix(self, prefix):
        return self.value.removeprefix(prefix)

    def removesuffix(self, suffix):
        return self.value.removesuffix(suffix)

    def replace(self, old, new, count=-1):
        return self.value.replace(old, new, count)

    def split(self, sep=None, maxsplit=-1):
        return self.value.split(sep, maxsplit)

    def rsplit(self, sep=None, maxsplit=-1):
        return self.value.rsplit(sep, maxsplit)

    def splitlines(self, keepends=False):
        return self.value.splitlines(keepends)

    def join(self, iterable):
        return self.value.join(iterable)

    def partition(self, sep):
        return self.value.partition(sep)

    def rpartition(self, sep):
        return self.value.rpartition(sep)

    def find(self, sub, *args):
        return self.value.find(sub, *args)

    def rfind(self, sub, *args):
        return self.value.rfind(sub, *args)

    def index(self, sub, *args):
        return self.value.index(sub, *args)

    def rindex(self, sub, *args):
        return self.value.rindex(sub, *args)

    def count(self, sub, *args):
        return self.value.count(sub, *args)

    def isalpha(self):
        return self.value.isalpha()

    def isdigit(self):
        return self.value.isdigit()

    def isalnum(self):
        return self.value.isalnum()

    def islower(self):
        return self.value.islower()

    def isupper(self):
        return self.value.isupper()

    def isspace(self):
        return self.value.isspace()

    def isascii(self):
        return self.value.isascii()

    def center(self, width, fillchar=" "):
        return self.value.center(width, fillchar)

    def ljust(self, width, fillchar=" "):
        return self.value.ljust(width, fillchar)

    def rjust(self, width, fillchar=" "):
        return self.value.rjust(width, fillchar)

    def zfill(self, width):
        return self.value.zfill(width)

    def encode(self, encoding="utf-8", errors="strict"):
        return self.value.encode(encoding, errors)


def _is_single_bit(n):
    return _builtin_isinstance(n, int) and not _builtin_isinstance(n, bool) and n > 0 and (n & (n - 1)) == 0


def _high_bit(n):
    return n.bit_length() - 1


def show_flag_values(value):
    """Return list of power-of-two flag values present in `value`."""
    n = value.value if _builtin_isinstance(value, _EnumBase) else int(value)
    out = []
    bit = 1
    while bit <= n:
        if n & bit:
            out.append(bit)
        bit <<= 1
    return out


class _FlagBase(_EnumBase):
    def _generate_next_value_(name, start, count, last_values):
        if not last_values:
            return 1
        highest = 0
        for v in last_values:
            if _builtin_isinstance(v, int) and v > highest:
                highest = v
        if highest <= 0:
            return 1
        return 1 << (_high_bit(highest) + 1)

    def _coerce_value(value):
        if _builtin_isinstance(value, _FlagBase):
            return value.value
        return int(value)

    def _make_flag(self, val):
        return self._enum_type_._from_flag_value(val)

    def __bool__(self):
        return bool(self.value)

    def __or__(self, other):
        if not _builtin_isinstance(other, self._enum_type_._enum_cls_):
            return NotImplemented
        return self._make_flag(self.value | other.value)

    def __and__(self, other):
        if not _builtin_isinstance(other, self._enum_type_._enum_cls_):
            return NotImplemented
        return self._make_flag(self.value & other.value)

    def __xor__(self, other):
        if not _builtin_isinstance(other, self._enum_type_._enum_cls_):
            return NotImplemented
        return self._make_flag(self.value ^ other.value)

    def __invert__(self):
        all_bits = self._enum_type_._flag_mask_
        return self._make_flag(all_bits & ~self.value)

    def __contains__(self, other):
        if not _builtin_isinstance(other, self._enum_type_._enum_cls_):
            raise TypeError(f"unsupported operand type(s) for 'in': '{type(other).__name__}' and '{self._enum_type_.__name__}'")
        if other.value == 0:
            return True
        return (self.value & other.value) == other.value

    def __iter__(self):
        return iter(
            m
            for m in self._enum_type_._single_bit_members_
            if (self.value & m.value) == m.value
        )

    def __eq__(self, other):
        if _builtin_isinstance(other, self._enum_type_._enum_cls_):
            return self.value == other.value
        return False

    def __hash__(self):
        return hash((self._enum_type_.__name__, self.value))

    def __repr__(self):
        label = self.name if self.name is not None else str(self.value)
        return f"<{self._enum_type_.__name__}.{label}: {self.value!r}>"

    def __str__(self):
        label = self.name if self.name is not None else str(self.value)
        return f"{self._enum_type_.__name__}.{label}"


class _IntFlagBase(_FlagBase, _IntEnumBase):
    def __or__(self, other):
        if _builtin_isinstance(other, self._enum_type_._enum_cls_):
            return self._make_flag(self.value | other.value)
        if _builtin_isinstance(other, int):
            return self._make_flag(self.value | other)
        return NotImplemented

    def __ror__(self, other):
        if _builtin_isinstance(other, int):
            return self._make_flag(other | self.value)
        return NotImplemented

    def __and__(self, other):
        if _builtin_isinstance(other, self._enum_type_._enum_cls_):
            return self._make_flag(self.value & other.value)
        if _builtin_isinstance(other, int):
            return self._make_flag(self.value & other)
        return NotImplemented

    def __rand__(self, other):
        if _builtin_isinstance(other, int):
            return self._make_flag(other & self.value)
        return NotImplemented

    def __xor__(self, other):
        if _builtin_isinstance(other, self._enum_type_._enum_cls_):
            return self._make_flag(self.value ^ other.value)
        if _builtin_isinstance(other, int):
            return self._make_flag(self.value ^ other)
        return NotImplemented

    def __rxor__(self, other):
        if _builtin_isinstance(other, int):
            return self._make_flag(other ^ self.value)
        return NotImplemented

    def __invert__(self):
        return self._make_flag(~self.value)

    def __eq__(self, other):
        ov = _IntEnumBase._other_int(other)
        if ov is None:
            return False
        return self.value == ov

    def __hash__(self):
        return hash(self.value)

    def __str__(self):
        return str(self.value)


class EnumType:
    """Metaclass-compatible Enum container for Monty."""

    def __init__(self, enum_cls, member_names=()):
        inherited_members = getattr(enum_cls, "_member_names_", None)
        if inherited_members:
            raise TypeError(f"{enum_cls.__name__}: cannot extend enumerations")

        self._enum_cls_ = enum_cls
        self.__name__ = enum_cls.__name__
        self._member_names_ = []
        self._member_map_ = {}
        self.__members__ = self._member_map_
        self._value2member_map_ = {}
        self._typed_value_map_ = {}
        self._composite_cache_ = {}
        self._single_bit_members_ = []
        self._flag_mask_ = 0
        self._is_flag_ = _builtin_issubclass(enum_cls, _FlagBase)
        self._is_int_flag_ = _builtin_issubclass(enum_cls, _IntFlagBase)
        self._is_int_enum_ = _builtin_issubclass(enum_cls, _IntEnumBase)
        self._is_str_enum_ = _builtin_issubclass(enum_cls, _StrEnumBase)

        # Build members in declaration order
        last_values = []
        auto_resolved = {}
        gen_next = getattr(enum_cls, "_generate_next_value_", _EnumBase._generate_next_value_)
        has_custom_init = _has_custom_method(enum_cls, "__init__")
        has_custom_new = _has_custom_method(enum_cls, "__new__")

        for attr_name in member_names:
            if not hasattr(enum_cls, attr_name):
                continue
            raw_val = getattr(enum_cls, attr_name)
            if _builtin_isinstance(raw_val, nonmember):
                setattr(enum_cls, attr_name, raw_val.value)
                setattr(self, attr_name, raw_val.value)
                continue
            if _builtin_isinstance(raw_val, member):
                raw_val = raw_val.value
            elif _is_callable_non_member(raw_val):
                continue

            val = _resolve_auto(raw_val, attr_name, last_values, auto_resolved, gen_next)
            auto_resolved[attr_name] = val

            # Coerce for IntEnum/StrEnum/Flag unless tuple args for custom __init__/__new__
            init_args = ()
            if (has_custom_init or has_custom_new) and _builtin_isinstance(val, tuple):
                init_args = val
                canonical_val = val[0] if len(val) > 0 else val
            else:
                canonical_val = val

            if self._is_str_enum_ and not has_custom_new:
                canonical_val = _StrEnumBase._coerce_value(canonical_val)
            elif (self._is_int_enum_ or self._is_flag_) and not has_custom_new:
                canonical_val = _IntEnumBase._coerce_value(canonical_val)

            # Alias check (exact type+value match so bool True and int 1 do not collide)
            existing = None
            typed_key = (_builtin_type(canonical_val).__name__, canonical_val)
            try:
                existing = self._typed_value_map_.get(typed_key)
            except TypeError:
                existing = None

            if existing is not None:
                self._member_map_[attr_name] = existing
                setattr(enum_cls, attr_name, existing)
                setattr(self, attr_name, existing)
                last_values.append(canonical_val)
                continue

            if has_custom_new:
                inst = enum_cls.__new__(enum_cls, *(init_args if init_args else (val,)))
                if not hasattr(inst, "_value_"):
                    inst._value_ = canonical_val
                canonical_val = inst._value_
            else:
                inst = object.__new__(enum_cls)
                inst._value_ = canonical_val

            inst._name_ = attr_name
            inst.name = attr_name
            inst.value = canonical_val
            inst._enum_type_ = self

            if has_custom_init and not has_custom_new:
                if init_args:
                    inst.__init__(*init_args)
                else:
                    inst.__init__(canonical_val)

            self._member_map_[attr_name] = inst
            if self._is_flag_:
                if _is_single_bit(canonical_val):
                    self._member_names_.append(attr_name)
                    self._single_bit_members_.append(inst)
                    self._flag_mask_ |= canonical_val
                else:
                    self._flag_mask_ |= max(0, canonical_val) if _builtin_isinstance(canonical_val, int) else 0
            else:
                self._member_names_.append(attr_name)

            try:
                self._typed_value_map_[(_builtin_type(canonical_val).__name__, canonical_val)] = inst
                if canonical_val not in self._value2member_map_:
                    self._value2member_map_[canonical_val] = inst
            except TypeError:
                pass
            setattr(enum_cls, attr_name, inst)
            setattr(self, attr_name, inst)
            last_values.append(canonical_val)

        setattr(enum_cls, "__members__", self._member_map_)
        setattr(enum_cls, "_member_names_", self._member_names_)
        setattr(enum_cls, "_member_map_", self._member_map_)
        setattr(enum_cls, "_value2member_map_", self._value2member_map_)
        setattr(enum_cls, "_enum_type_", self)

    def _from_flag_value(self, value):
        if not _builtin_isinstance(value, int) or _builtin_isinstance(value, bool):
            raise ValueError(f"{value!r} is not a valid {self.__name__}")
        existing = self._value2member_map_.get(value)
        if existing is not None:
            return existing
        cached = self._composite_cache_.get(value)
        if cached is not None:
            return cached
        if not self._is_int_flag_ and (value & ~self._flag_mask_) != 0:
            raise ValueError(f"{value!r} is not a valid {self.__name__}")
        parts = [m.name for m in self._single_bit_members_ if (value & m.value) == m.value]
        comp_name = "|".join(parts) if parts else None
        inst = object.__new__(self._enum_cls_)
        inst._name_ = comp_name
        inst.name = comp_name
        inst._value_ = value
        inst.value = value
        inst._enum_type_ = self
        self._composite_cache_[value] = inst
        return inst

    def __call__(self, value, names=None, *, module=None, qualname=None, type=None, start=1, boundary=None):
        # Functional API: Enum("Animal", ["ANT", "BEE"]) or Enum("Animal", "ANT BEE")
        if names is not None:
            return _create_functional_enum(self._enum_cls_, value, names, start=start)
        if _builtin_isinstance(value, self._enum_cls_):
            return value
        try:
            member_obj = self._typed_value_map_.get((_builtin_type(value).__name__, value))
            if member_obj is None:
                member_obj = self._value2member_map_.get(value)
        except TypeError:
            member_obj = None
        if member_obj is not None:
            return member_obj
        if self._is_flag_ and _builtin_isinstance(value, int) and not _builtin_isinstance(value, bool):
            return self._from_flag_value(value)
        if hasattr(self._enum_cls_, "_missing_"):
            res = self._enum_cls_._missing_(self, value)
            if res is not None:
                return res
        raise ValueError(f"{value!r} is not a valid {self.__name__}")

    def __getitem__(self, name):
        return self._member_map_[name]

    def __iter__(self):
        return iter([self._member_map_[name] for name in self._member_names_])

    def __reversed__(self):
        return iter([self._member_map_[name] for name in reversed(self._member_names_)])

    def __len__(self):
        return len(self._member_names_)

    def __contains__(self, item):
        if _builtin_isinstance(item, self._enum_cls_):
            return True
        try:
            return item in self._value2member_map_
        except TypeError:
            return False

    def __repr__(self):
        return f"<enum '{self.__name__}'>"

    def __eq__(self, other):
        return other is self or other is self._enum_cls_

    def __hash__(self):
        return id(self)


EnumMeta = EnumType


def _has_custom_method(cls, method_name):
    if not hasattr(cls, method_name):
        return False
    fn = getattr(cls, method_name)
    base_fns = (
        getattr(_EnumBase, method_name, None),
        getattr(_IntEnumBase, method_name, None),
        getattr(_StrEnumBase, method_name, None),
        getattr(_FlagBase, method_name, None),
        getattr(_IntFlagBase, method_name, None),
        getattr(object, method_name, None),
    )
    return fn not in base_fns


def _is_callable_non_member(val):
    if _builtin_isinstance(val, (_AutoValue, _AutoCombo)):
        return False
    tname = type(val).__name__
    return tname in ("function", "builtin_function_or_method", "method", "type")


def _resolve_auto(raw_val, attr_name, last_values, auto_resolved, gen_next):
    if _builtin_isinstance(raw_val, _AutoValue):
        if raw_val.value is not None:
            return raw_val.value
        return gen_next(attr_name, 1, len(last_values), list(last_values))
    if _builtin_isinstance(raw_val, _AutoCombo):
        l = _resolve_auto(raw_val.left, attr_name, last_values, auto_resolved, gen_next)
        r = _resolve_auto(raw_val.right, attr_name, last_values, auto_resolved, gen_next)
        if raw_val.op == "|":
            return l | r
        if raw_val.op == "&":
            return l & r
        if raw_val.op == "^":
            return l ^ r
    return raw_val


def _create_functional_enum(base_cls, class_name, names, start=1):
    if _builtin_isinstance(names, str):
        parts = [p for p in names.replace(",", " ").split() if p]
        pairs = [(p, start + idx) for idx, p in enumerate(parts)]
    elif _builtin_isinstance(names, dict):
        pairs = list(names.items())
    else:
        pairs = []
        idx = start
        for item in names:
            if _builtin_isinstance(item, str):
                pairs.append((item, idx))
                idx += 1
            elif _builtin_isinstance(item, (tuple, list)) and len(item) == 2:
                pairs.append((item[0], item[1]))
            else:
                raise ValueError(f"invalid enum member specification: {item!r}")

    ns = {}
    member_names = []
    for k, v in pairs:
        ns[k] = v
        member_names.append(k)
    new_cls = type(class_name, (base_cls,), ns)
    return EnumType(new_cls, member_names)


# Built-in Enum base types
Enum = EnumType(_EnumBase)
ReprEnum = EnumType(_ReprEnumBase)
IntEnum = EnumType(_IntEnumBase)
StrEnum = EnumType(_StrEnumBase)
Flag = EnumType(_FlagBase)
IntFlag = EnumType(_IntFlagBase)


def unique(enumeration):
    """Class decorator for enumerations ensuring unique member values."""
    duplicates = []
    for name, mem in enumeration.__members__.items():
        if name != mem.name:
            duplicates.append((name, mem.name))
    if duplicates:
        alias_details = ", ".join(f"{alias} -> {name}" for alias, name in duplicates)
        raise ValueError(f"duplicate values found in {enumeration!r}: {alias_details}")
    return enumeration


def global_enum(cls, update_str=False):
    """Decorator compatible stub returning the enum class."""
    return cls


class _EnumCheckCls(_StrEnumBase):
    CONTINUOUS = "no skipped integer values"
    NAMED_FLAGS = "multi-flag aliases may not contain unnamed flags"
    UNIQUE = "one name per value"


EnumCheck = EnumType(_EnumCheckCls, ("CONTINUOUS", "NAMED_FLAGS", "UNIQUE"))
CONTINUOUS = EnumCheck.CONTINUOUS
NAMED_FLAGS = EnumCheck.NAMED_FLAGS
UNIQUE = EnumCheck.UNIQUE


class _FlagBoundaryCls(_StrEnumBase):
    STRICT = "strict"
    CONFORM = "conform"
    EJECT = "eject"
    KEEP = "keep"


FlagBoundary = EnumType(_FlagBoundaryCls, ("STRICT", "CONFORM", "EJECT", "KEEP"))
STRICT = FlagBoundary.STRICT
CONFORM = FlagBoundary.CONFORM
EJECT = FlagBoundary.EJECT
KEEP = FlagBoundary.KEEP


def verify(*checks):
    """Class decorator verifying various constraints on an Enum."""
    def decorator(enumeration):
        for check in checks:
            if check == UNIQUE:
                unique(enumeration)
            elif check == CONTINUOUS:
                vals = sorted(m.value for m in enumeration if _builtin_isinstance(m.value, int))
                if vals:
                    missing = [v for v in range(vals[0], vals[-1] + 1) if v not in vals]
                    if missing:
                        raise ValueError(f"invalid enum {enumeration.__name__!r}: missing values {missing}")
        return enumeration
    return decorator


# ---------------------------------------------------------------------------
# Internal hooks used by Nanocell's AST rewrite in `polyfill.rs`.
# ---------------------------------------------------------------------------


def _nc_enum_base(base):
    if _builtin_isinstance(base, EnumType):
        return base._enum_cls_
    return base


def _nc_enum_class(member_names):
    def _wrap(cls):
        if _builtin_isinstance(cls, EnumType):
            return cls
        if _builtin_issubclass(cls, _EnumBase):
            return EnumType(cls, member_names)
        return cls
    return _wrap


def _unwrap_classinfo(classinfo):
    if _builtin_isinstance(classinfo, EnumType):
        return classinfo._enum_cls_
    if _builtin_isinstance(classinfo, tuple):
        return tuple(_unwrap_classinfo(item) for item in classinfo)
    return classinfo


def _nc_isinstance(obj, classinfo):
    return _builtin_isinstance(obj, _unwrap_classinfo(classinfo))


def _nc_issubclass(cls, classinfo):
    if _builtin_isinstance(cls, EnumType):
        cls = cls._enum_cls_
    return _builtin_issubclass(cls, _unwrap_classinfo(classinfo))
