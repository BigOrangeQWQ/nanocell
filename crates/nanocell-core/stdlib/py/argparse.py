"""Python stdlib `argparse` implementation for Nanocell's Monty runtime."""

import io as _io
import os as _os
import re as _re
import sys as _sys

import _nanocell_runtime as _runtime

__all__ = [
    "Action",
    "ArgumentDefaultsHelpFormatter",
    "ArgumentError",
    "ArgumentParser",
    "ArgumentTypeError",
    "BooleanOptionalAction",
    "FileType",
    "HelpFormatter",
    "MetavarTypeHelpFormatter",
    "Namespace",
    "ONE_OR_MORE",
    "OPTIONAL",
    "PARSER",
    "REMAINDER",
    "RawDescriptionHelpFormatter",
    "RawTextHelpFormatter",
    "SUPPRESS",
    "ZERO_OR_MORE",
]

SUPPRESS = "==SUPPRESS=="
OPTIONAL = "?"
ZERO_OR_MORE = "*"
ONE_OR_MORE = "+"
PARSER = "A..."
REMAINDER = "..."
_UNRECOGNIZED_ARGS_ATTR = "_unrecognized_args"
_NUM_RE = _re.compile(r"^-(\d+|\d*\.\d+)([eE][+-]?\d+)?$")


def _write_stream(stream, text):
    if stream is None:
        stream = _sys.stdout
    if stream is _sys.stdout or stream is _sys.stderr:
        print(text, end="", file=stream)
    else:
        stream.write(text)


def _default_argv():
    av = _runtime.argv()
    if av:
        return list(av)
    return list(_sys.argv)


ArgumentError = ValueError
ArgumentTypeError = ValueError


def _make_argument_error(argument, message):
    arg_name = _get_action_name(argument)
    if arg_name is None:
        return ArgumentError(message)
    return ArgumentError(f"argument {arg_name}: {message}")


def _get_action_name(argument):
    if argument is None:
        return None
    if argument.option_strings:
        return "/".join(argument.option_strings)
    if argument.metavar not in (None, SUPPRESS):
        if isinstance(argument.metavar, tuple):
            return "/".join(argument.metavar)
        return str(argument.metavar)
    if argument.dest not in (None, SUPPRESS):
        return str(argument.dest)
    return None


def _ns_set(ns, name, value):
    setattr(ns, name, value)
    if isinstance(ns, Namespace) and name != "_nc_keys":
        keys = getattr(ns, "_nc_keys", None)
        if keys is not None and name not in keys:
            keys.append(name)


class Namespace:
    """Simple object for storing attributes parsed by ArgumentParser."""

    def __init__(self, **kwargs):
        self._nc_keys = []
        for name, value in kwargs.items():
            _ns_set(self, name, value)

    def __setattr__(self, name, value):
        object.__setattr__(self, name, value)
        if name != "_nc_keys":
            keys = getattr(self, "_nc_keys", None)
            if keys is not None and name not in keys:
                keys.append(name)

    def _as_dict(self):
        out = {}
        for k in self._nc_keys:
            if hasattr(self, k):
                out[k] = getattr(self, k)
        return out

    def __eq__(self, other):
        if not isinstance(other, Namespace):
            return NotImplemented
        return self._as_dict() == other._as_dict()

    def __contains__(self, key):
        return key in self._nc_keys and hasattr(self, key)

    def __repr__(self):
        items = [f"{k}={getattr(self, k)!r}" for k in self._nc_keys if hasattr(self, k)]
        return f"Namespace({', '.join(items)})"


class FileType:
    """Factory for creating file object types."""

    def __init__(self, mode="r", bufsize=-1, encoding=None, errors=None):
        self._mode = mode
        self._bufsize = bufsize
        self._encoding = encoding
        self._errors = errors

    def __call__(self, string):
        if string == "-":
            if "r" in self._mode:
                data = _runtime.stdin_text()
                if "b" in self._mode:
                    return _io.BytesIO(data.encode("utf-8"))
                return _io.StringIO(data)
            if any(c in self._mode for c in "wax"):
                return _sys.stdout
            raise ValueError(f'argument "-" with mode {self._mode!r}')
        try:
            return open(string, self._mode)
        except OSError as e:
            raise ArgumentTypeError(f"can't open '{string}': {e}")

    def __repr__(self):
        return f"FileType({self._mode!r})"


class HelpFormatter:
    def __init__(self, prog, indent_increment=2, max_help_position=24, width=80):
        self._prog = prog
        self._indent_increment = indent_increment
        self._max_help_position = max_help_position
        self._width = width
        self._parts = []

    def format_usage(self, usage, actions, groups, prefix="usage: "):
        if usage is not None:
            return f"{prefix}{usage}\n"
        parts = [self._prog]
        for action in actions:
            if action.help is SUPPRESS:
                continue
            if action.option_strings:
                opt = action.option_strings[0]
                if action.nargs == 0:
                    piece = opt
                else:
                    mv = _format_metavar(action)
                    piece = f"{opt} {mv}"
                if not action.required:
                    piece = f"[{piece}]"
                parts.append(piece)
            else:
                mv = _format_metavar(action)
                if action.nargs == OPTIONAL:
                    piece = f"[{mv}]"
                elif action.nargs == ZERO_OR_MORE:
                    piece = f"[{mv} ...]"
                elif action.nargs == ONE_OR_MORE:
                    piece = f"{mv} [{mv} ...]"
                else:
                    piece = mv
                parts.append(piece)
        return f"{prefix}{' '.join(parts)}\n"

    def format_help(self, parser):
        lines = [self.format_usage(parser.usage, parser._actions, parser._mutually_exclusive_groups)]
        if parser.description:
            lines.append("\n" + parser.description.strip() + "\n")
        for group in parser._action_groups:
            visible = [a for a in group._group_actions if a.help is not SUPPRESS]
            if not visible:
                continue
            lines.append(f"\n{group.title}:\n")
            if group.description:
                lines.append(f"  {group.description.strip()}\n")
            for action in visible:
                if action.option_strings:
                    if action.nargs == 0:
                        lhs = ", ".join(action.option_strings)
                    else:
                        mv = _format_metavar(action)
                        lhs = ", ".join(f"{o} {mv}" for o in action.option_strings)
                else:
                    lhs = _format_metavar(action)
                help_text = self._expand_help(action)
                if help_text:
                    if len(lhs) <= 20:
                        lines.append(f"  {lhs:<22}{help_text}\n")
                    else:
                        lines.append(f"  {lhs}\n{' ' * 24}{help_text}\n")
                else:
                    lines.append(f"  {lhs}\n")
        if parser.epilog:
            lines.append("\n" + parser.epilog.strip() + "\n")
        return "".join(lines)

    def _expand_help(self, action):
        if not action.help or action.help is SUPPRESS:
            return ""
        text = str(action.help)
        params = {
            "prog": self._prog,
            "dest": action.dest,
            "default": action.default,
            "choices": ", ".join(str(c) for c in action.choices) if action.choices else None,
            "metavar": action.metavar,
        }
        try:
            return text % params
        except Exception:
            return text


class RawDescriptionHelpFormatter(HelpFormatter):
    pass


class RawTextHelpFormatter(HelpFormatter):
    pass


class ArgumentDefaultsHelpFormatter(HelpFormatter):
    def _expand_help(self, action):
        text = HelpFormatter._expand_help(self, action)
        if action.default is not SUPPRESS and "%(default)" not in str(action.help or ""):
            if action.option_strings or action.nargs in (OPTIONAL, ZERO_OR_MORE):
                suffix = f" (default: {action.default})"
                text = (text + suffix) if text else suffix.strip()
        return text


class MetavarTypeHelpFormatter(HelpFormatter):
    pass


def _format_metavar(action):
    if action.metavar is not None:
        if isinstance(action.metavar, tuple):
            return " ".join(action.metavar)
        return str(action.metavar)
    if action.choices is not None:
        return "{" + ",".join(str(c) for c in action.choices) + "}"
    if action.option_strings:
        return str(action.dest).upper()
    return str(action.dest)


class Action:
    """Base class for argparse actions."""

    def __init__(
        self,
        option_strings,
        dest,
        nargs=None,
        const=None,
        default=None,
        type=None,
        choices=None,
        required=False,
        help=None,
        metavar=None,
    ):
        self.option_strings = list(option_strings)
        self.dest = dest
        self.nargs = nargs
        self.const = const
        self.default = default
        self.type = type
        self.choices = choices
        self.required = required
        self.help = help
        self.metavar = metavar

    def __call__(self, parser, namespace, values, option_string=None):
        raise NotImplementedError("Action.__call__ must be overridden")

    def __repr__(self):
        return f"{type(self).__name__}(option_strings={self.option_strings!r}, dest={self.dest!r})"


class _StoreAction(Action):
    def __call__(self, parser, namespace, values, option_string=None):
        _ns_set(namespace, self.dest, values)


class _StoreConstAction(Action):
    def __init__(self, option_strings, dest, const=None, default=None, required=False, help=None, metavar=None):
        Action.__init__(
            self,
            option_strings=option_strings,
            dest=dest,
            nargs=0,
            const=const,
            default=default,
            required=required,
            help=help,
            metavar=metavar,
        )

    def __call__(self, parser, namespace, values, option_string=None):
        _ns_set(namespace, self.dest, self.const)


class _StoreTrueAction(_StoreConstAction):
    def __init__(self, option_strings, dest, default=False, required=False, help=None):
        _StoreConstAction.__init__(
            self,
            option_strings=option_strings,
            dest=dest,
            const=True,
            default=default,
            required=required,
            help=help,
        )


class _StoreFalseAction(_StoreConstAction):
    def __init__(self, option_strings, dest, default=True, required=False, help=None):
        _StoreConstAction.__init__(
            self,
            option_strings=option_strings,
            dest=dest,
            const=False,
            default=default,
            required=required,
            help=help,
        )


class _AppendAction(Action):
    def __call__(self, parser, namespace, values, option_string=None):
        items = getattr(namespace, self.dest, None)
        if items is None:
            items = []
        else:
            items = list(items)
        items.append(values)
        _ns_set(namespace, self.dest, items)


class _AppendConstAction(Action):
    def __init__(self, option_strings, dest, const=None, default=None, required=False, help=None, metavar=None):
        Action.__init__(
            self,
            option_strings=option_strings,
            dest=dest,
            nargs=0,
            const=const,
            default=default,
            required=required,
            help=help,
            metavar=metavar,
        )

    def __call__(self, parser, namespace, values, option_string=None):
        items = getattr(namespace, self.dest, None)
        if items is None:
            items = []
        else:
            items = list(items)
        items.append(self.const)
        _ns_set(namespace, self.dest, items)


class _ExtendAction(Action):
    def __call__(self, parser, namespace, values, option_string=None):
        items = getattr(namespace, self.dest, None)
        if items is None:
            items = []
        else:
            items = list(items)
        if isinstance(values, list):
            items.extend(values)
        else:
            items.append(values)
        _ns_set(namespace, self.dest, items)


class _CountAction(Action):
    def __init__(self, option_strings, dest, default=None, required=False, help=None):
        Action.__init__(
            self,
            option_strings=option_strings,
            dest=dest,
            nargs=0,
            default=default,
            required=required,
            help=help,
        )

    def __call__(self, parser, namespace, values, option_string=None):
        count = getattr(namespace, self.dest, None)
        if count is None:
            count = 0
        _ns_set(namespace, self.dest, count + 1)


class _HelpAction(Action):
    def __init__(self, option_strings, dest=SUPPRESS, default=SUPPRESS, help=None):
        Action.__init__(
            self,
            option_strings=option_strings,
            dest=dest,
            default=default,
            nargs=0,
            help=help,
        )

    def __call__(self, parser, namespace, values, option_string=None):
        parser.print_help()
        parser.exit(0)


class _VersionAction(Action):
    def __init__(self, option_strings, version=None, dest=SUPPRESS, default=SUPPRESS, help="show program's version number and exit"):
        Action.__init__(
            self,
            option_strings=option_strings,
            dest=dest,
            default=default,
            nargs=0,
            help=help,
        )
        self.version = version

    def __call__(self, parser, namespace, values, option_string=None):
        ver = self.version if self.version is not None else getattr(parser, "version", "")
        text = str(ver).replace("%(prog)s", parser.prog)
        _write_stream(_sys.stdout, text + "\n")
        parser.exit(0)


class BooleanOptionalAction(Action):
    """Action supporting `--foo` and `--no-foo` boolean flags."""

    def __init__(self, option_strings, dest, default=None, type=None, choices=None, required=False, help=None, metavar=None):
        expanded = []
        for opt in option_strings:
            expanded.append(opt)
            if opt.startswith("--"):
                expanded.append("--no-" + opt[2:])
        Action.__init__(
            self,
            option_strings=expanded,
            dest=dest,
            nargs=0,
            default=default,
            type=type,
            choices=choices,
            required=required,
            help=help,
            metavar=metavar,
        )

    def __call__(self, parser, namespace, values, option_string=None):
        if option_string in self.option_strings:
            _ns_set(namespace, self.dest, not option_string.startswith("--no-"))


class _SubParsersAction(Action):
    def __init__(self, option_strings, prog, parser_class, dest=SUPPRESS, required=False, help=None, metavar=None):
        self._prog_prefix = prog
        self._parser_class = parser_class
        self._name_parser_map = {}
        self.choices = self._name_parser_map
        Action.__init__(
            self,
            option_strings=option_strings,
            dest=dest,
            nargs=PARSER,
            choices=self._name_parser_map,
            required=required,
            help=help,
            metavar=metavar,
        )

    def add_parser(self, name, *, aliases=(), help=None, **kwargs):
        if "prog" not in kwargs:
            kwargs["prog"] = f"{self._prog_prefix} {name}"
        parser = self._parser_class(**kwargs)
        self._name_parser_map[name] = parser
        for alias in aliases:
            self._name_parser_map[alias] = parser
        return parser

    def __call__(self, parser, namespace, values, option_string=None):
        parser_name = values[0]
        arg_strings = values[1:]
        if self.dest is not SUPPRESS:
            _ns_set(namespace, self.dest, parser_name)
        if parser_name not in self._name_parser_map:
            valid = ", ".join(repr(k) for k in self._name_parser_map.keys())
            raise _make_argument_error(self, f"invalid choice: {parser_name!r} (choose from {valid})")
        subparser = self._name_parser_map[parser_name]
        subns, extras = subparser.parse_known_args(arg_strings, None)
        for k, v in subns._as_dict().items():
            _ns_set(namespace, k, v)
        if extras:
            existing = getattr(namespace, _UNRECOGNIZED_ARGS_ATTR, [])
            _ns_set(namespace, _UNRECOGNIZED_ARGS_ATTR, list(existing) + list(extras))


_ACTION_REGISTRY = {
    None: _StoreAction,
    "store": _StoreAction,
    "store_const": _StoreConstAction,
    "store_true": _StoreTrueAction,
    "store_false": _StoreFalseAction,
    "append": _AppendAction,
    "append_const": _AppendConstAction,
    "extend": _ExtendAction,
    "count": _CountAction,
    "help": _HelpAction,
    "version": _VersionAction,
    "parsers": _SubParsersAction,
}


class _ActionsContainer:
    def __init__(self, description=None, prefix_chars="-", argument_default=None, conflict_handler="error"):
        self.description = description
        self.prefix_chars = prefix_chars
        self.argument_default = argument_default
        self.conflict_handler = conflict_handler
        self._actions = []
        self._option_string_actions = {}
        self._action_groups = []
        self._mutually_exclusive_groups = []
        self._defaults = {}
        self._has_negative_number_optionals = False

    def set_defaults(self, **kwargs):
        self._defaults.update(kwargs)
        for action in self._actions:
            if action.dest in kwargs:
                action.default = kwargs[action.dest]

    def get_default(self, dest):
        for action in self._actions:
            if action.dest == dest and action.default is not None:
                return action.default
        return self._defaults.get(dest, None)

    def add_argument(self, *args, **kwargs):
        if not args or (len(args) == 1 and args[0][0] not in self.prefix_chars):
            if args and "dest" in kwargs:
                raise ValueError("dest supplied twice for positional argument")
            option_strings = []
            dest = args[0] if args else kwargs.pop("dest", None)
            if "required" in kwargs:
                raise TypeError("'required' is an invalid argument for positionals")
            nargs = kwargs.get("nargs")
            required = nargs not in (OPTIONAL, ZERO_OR_MORE) and "default" not in kwargs
            kwargs["required"] = required
        else:
            option_strings = list(args)
            dest = kwargs.pop("dest", None)
            if dest is None:
                long_opts = [o for o in option_strings if len(o) > 1 and o[1] in self.prefix_chars]
                chosen = long_opts[0] if long_opts else option_strings[0]
                dest = chosen.lstrip(self.prefix_chars).replace("-", "_")
            for opt in option_strings:
                if _NUM_RE.match(opt):
                    self._has_negative_number_optionals = True

        action_spec = kwargs.pop("action", "store")
        if isinstance(action_spec, str) or action_spec is None:
            if action_spec not in _ACTION_REGISTRY:
                raise ValueError(f"unknown action {action_spec!r}")
            action_cls = _ACTION_REGISTRY[action_spec]
        else:
            action_cls = action_spec

        if "default" not in kwargs:
            if dest in self._defaults:
                kwargs["default"] = self._defaults[dest]
            elif self.argument_default is not None:
                kwargs["default"] = self.argument_default

        action = action_cls(option_strings=option_strings, dest=dest, **kwargs)
        return self._add_action(action)

    def _add_action(self, action):
        self._check_conflict(action)
        self._actions.append(action)
        for opt in action.option_strings:
            self._option_string_actions[opt] = action
            if _NUM_RE.match(opt):
                self._has_negative_number_optionals = True
        return action

    def _check_conflict(self, action):
        conflicts = [opt for opt in action.option_strings if opt in self._option_string_actions]
        if not conflicts:
            return
        if self.conflict_handler == "resolve":
            for opt in conflicts:
                old = self._option_string_actions.pop(opt)
                if opt in old.option_strings:
                    old.option_strings.remove(opt)
                if not old.option_strings and old in self._actions:
                    self._actions.remove(old)
        else:
            conflict_str = ", ".join(conflicts)
            raise _make_argument_error(action, f"conflicting option string: {conflict_str}")

    def add_argument_group(self, title=None, description=None):
        group = _ArgumentGroup(self, title=title, description=description)
        self._action_groups.append(group)
        return group

    def add_mutually_exclusive_group(self, required=False):
        group = _MutuallyExclusiveGroup(self, required=required)
        self._mutually_exclusive_groups.append(group)
        return group


class _ArgumentGroup(_ActionsContainer):
    def __init__(self, container, title=None, description=None):
        _ActionsContainer.__init__(
            self,
            description=description,
            prefix_chars=container.prefix_chars,
            argument_default=container.argument_default,
            conflict_handler=container.conflict_handler,
        )
        self.title = title
        self._container = container
        self._group_actions = []
        self._actions = container._actions
        self._option_string_actions = container._option_string_actions
        self._defaults = container._defaults
        self._action_groups = container._action_groups
        self._mutually_exclusive_groups = container._mutually_exclusive_groups

    def _add_action(self, action):
        action = self._container._add_action(action)
        self._group_actions.append(action)
        return action


class _MutuallyExclusiveGroup(_ArgumentGroup):
    def __init__(self, container, required=False):
        _ArgumentGroup.__init__(self, container)
        self.required = required

    def _add_action(self, action):
        if action.required and action.option_strings:
            raise ValueError("mutually exclusive arguments must be optional")
        action = self._container._add_action(action)
        self._group_actions.append(action)
        return action


class ArgumentParser(_ActionsContainer):
    """Object for parsing command line strings into Python objects."""

    def __init__(
        self,
        prog=None,
        usage=None,
        description=None,
        epilog=None,
        parents=(),
        formatter_class=HelpFormatter,
        prefix_chars="-",
        fromfile_prefix_chars=None,
        argument_default=None,
        conflict_handler="error",
        add_help=True,
        allow_abbrev=True,
        exit_on_error=True,
    ):
        _ActionsContainer.__init__(
            self,
            description=description,
            prefix_chars=prefix_chars,
            argument_default=argument_default,
            conflict_handler=conflict_handler,
        )
        if prog is None:
            av = _default_argv()
            prog = _os.path.basename(av[0]) if av and av[0] else "main.py"
        self.prog = prog
        self.usage = usage
        self.epilog = epilog
        self.formatter_class = formatter_class
        self.fromfile_prefix_chars = fromfile_prefix_chars
        self.add_help = add_help
        self.allow_abbrev = allow_abbrev
        self.exit_on_error = exit_on_error
        self._subparsers = None

        self._positionals = self.add_argument_group("positional arguments")
        self._optionals = self.add_argument_group("options")

        default_prefix = "-" if "-" in prefix_chars else prefix_chars[0]
        if self.add_help:
            self.add_argument(
                default_prefix + "h",
                default_prefix * 2 + "help",
                action="help",
                default=SUPPRESS,
                help="show this help message and exit",
            )

        for parent in parents:
            for action in parent._actions:
                if action.option_strings:
                    self._optionals._add_action(action)
                else:
                    self._positionals._add_action(action)
            self._defaults.update(parent._defaults)

    def _add_action(self, action):
        action = _ActionsContainer._add_action(self, action)
        if action.option_strings:
            if action not in self._optionals._group_actions:
                self._optionals._group_actions.append(action)
        else:
            if action not in self._positionals._group_actions:
                self._positionals._group_actions.append(action)
        return action

    def add_subparsers(
        self,
        *,
        title="subcommands",
        description=None,
        prog=None,
        parser_class=None,
        action=_SubParsersAction,
        dest=SUPPRESS,
        required=False,
        help=None,
        metavar=None,
    ):
        if self._subparsers is not None:
            self.error("cannot have multiple subparser arguments")
        if parser_class is None:
            parser_class = ArgumentParser
        if prog is None:
            prog = self.prog
        group = self.add_argument_group(title=title, description=description)
        sub_action = action(
            option_strings=[],
            prog=prog,
            parser_class=parser_class,
            dest=dest,
            required=required,
            help=help,
            metavar=metavar,
        )
        group._add_action(sub_action)
        self._subparsers = group
        return sub_action

    def _is_end_of_options(self, token):
        if token in self._option_string_actions:
            return False
        return len(token) == 2 and token[0] in self.prefix_chars and token[1] == token[0]

    def _is_option_token(self, token):
        if not token or len(token) < 2 or token[0] not in self.prefix_chars:
            return False
        if self._is_end_of_options(token):
            return False
        if _NUM_RE.match(token) and not self._has_negative_number_optionals:
            return False
        return True

    def _lookup_option(self, opt_str):
        if opt_str in self._option_string_actions:
            return opt_str, self._option_string_actions[opt_str]
        # Long option abbreviation
        if self.allow_abbrev and len(opt_str) > 2 and opt_str[0] in self.prefix_chars and opt_str[1] in self.prefix_chars:
            matches = [
                (k, a)
                for k, a in self._option_string_actions.items()
                if k.startswith(opt_str)
            ]
            if len(matches) == 1:
                return matches[0]
            if len(matches) > 1:
                names = ", ".join(k for k, _ in matches)
                self.error(f"ambiguous option: {opt_str} could match {names}")
        return None, None

    def _convert_type(self, action, arg_string):
        type_func = action.type
        if type_func is None:
            return arg_string
        try:
            return type_func(arg_string)
        except ArgumentTypeError as e:
            raise _make_argument_error(action, str(e))
        except (TypeError, ValueError) as e:
            name = getattr(type_func, "__name__", repr(type_func))
            raise _make_argument_error(action, f"invalid {name} value: {arg_string!r}")

    def _convert_value(self, action, arg_string):
        val = self._convert_type(action, arg_string)
        if action.choices is not None and val not in action.choices:
            valid = ", ".join(repr(c) for c in action.choices)
            raise _make_argument_error(action, f"invalid choice: {val!r} (choose from {valid})")
        return val

    def _expand_fromfile(self, arg_strings):
        if not self.fromfile_prefix_chars:
            return list(arg_strings)
        out = []
        for s in arg_strings:
            if s and s[0] in self.fromfile_prefix_chars:
                path = s[1:]
                try:
                    with open(path, "r") as f:
                        for line in f.read().splitlines():
                            line = line.strip()
                            if line:
                                out.append(line)
                except OSError as e:
                    self.error(str(e))
            else:
                out.append(s)
        return out

    def parse_args(self, args=None, namespace=None):
        ns, extras = self.parse_known_args(args, namespace)
        if extras:
            self.error(f"unrecognized arguments: {' '.join(extras)}")
        return ns

    def parse_known_args(self, args=None, namespace=None):
        if args is None:
            av = _default_argv()
            args = av[1:] if len(av) > 1 else []
        else:
            args = [str(a) for a in args]

        args = self._expand_fromfile(args)

        if namespace is None:
            namespace = Namespace()

        # Populate defaults
        for action in self._actions:
            if action.dest is not SUPPRESS and not hasattr(namespace, action.dest):
                if action.default is not SUPPRESS:
                    _ns_set(namespace, action.dest, action.default)
        for dest, val in self._defaults.items():
            if not hasattr(namespace, dest):
                _ns_set(namespace, dest, val)

        try:
            extras = self._parse_known_args(args, namespace)
        except ArgumentError as err:
            if self.exit_on_error:
                self.error(str(err))
            raise
        return namespace, extras

    def parse_intermixed_args(self, args=None, namespace=None):
        return self.parse_args(args, namespace)

    def _parse_known_args(self, arg_strings, namespace):
        extras = []
        seen_actions = []
        seen_non_default_actions = []
        positionals = [a for a in self._actions if not a.option_strings]
        pos_tokens = []
        force_positional = False
        i = 0
        n = len(arg_strings)

        def record_seen(act):
            if act not in seen_actions:
                seen_actions.append(act)
            if act not in seen_non_default_actions:
                seen_non_default_actions.append(act)

        def check_mutex(act):
            for group in self._mutually_exclusive_groups:
                if act in group._group_actions:
                    for other in group._group_actions:
                        if other is not act and other in seen_non_default_actions:
                            raise _make_argument_error(
                                act, f"not allowed with argument {_get_action_name(other)}"
                            )

        def consume_option_values(action, opt_str, attached, idx):
            nargs = action.nargs
            if nargs == 0:
                if attached is not None:
                    raise _make_argument_error(action, f"ignored explicit argument {attached!r}")
                return None, idx
            if nargs is None:
                if attached is not None:
                    return self._convert_value(action, attached), idx
                if idx >= n or (not force_positional and self._is_option_token(arg_strings[idx])):
                    raise _make_argument_error(action, "expected one argument")
                return self._convert_value(action, arg_strings[idx]), idx + 1
            if nargs == OPTIONAL:
                if attached is not None:
                    return self._convert_value(action, attached), idx
                if idx < n and (force_positional or not self._is_option_token(arg_strings[idx])):
                    return self._convert_value(action, arg_strings[idx]), idx + 1
                return action.const, idx
            if nargs in (ZERO_OR_MORE, ONE_OR_MORE):
                vals = []
                if attached is not None:
                    vals.append(self._convert_value(action, attached))
                while idx < n and (force_positional or not self._is_option_token(arg_strings[idx])):
                    vals.append(self._convert_value(action, arg_strings[idx]))
                    idx += 1
                if nargs == ONE_OR_MORE and not vals:
                    raise _make_argument_error(action, "expected at least one argument")
                return vals, idx
            if nargs == REMAINDER:
                vals = []
                if attached is not None:
                    vals.append(self._convert_value(action, attached))
                while idx < n:
                    vals.append(self._convert_value(action, arg_strings[idx]))
                    idx += 1
                return vals, idx
            if isinstance(nargs, int):
                vals = []
                if attached is not None:
                    vals.append(self._convert_value(action, attached))
                while len(vals) < nargs:
                    if idx >= n or (not force_positional and self._is_option_token(arg_strings[idx])):
                        raise _make_argument_error(action, f"expected {nargs} argument(s)")
                    vals.append(self._convert_value(action, arg_strings[idx]))
                    idx += 1
                return vals, idx
            raise ValueError(f"invalid nargs: {nargs!r}")

        # Check if we have a subparsers positional waiting
        subparser_action = None
        for p in positionals:
            if p.nargs == PARSER:
                subparser_action = p
                break

        while i < n:
            tok = arg_strings[i]
            if not force_positional and self._is_end_of_options(tok):
                force_positional = True
                i += 1
                continue

            if not force_positional and self._is_option_token(tok):
                # Long option (`--foo` or `--foo=bar`) or single exact match
                if "=" in tok:
                    opt_part, attached = tok.split("=", 1)
                else:
                    opt_part, attached = tok, None

                matched_opt, action = self._lookup_option(opt_part)
                if action is not None:
                    i += 1
                    val, i = consume_option_values(action, matched_opt, attached, i)
                    check_mutex(action)
                    record_seen(action)
                    action(self, namespace, val, matched_opt)
                    continue

                # Short bundled options (`-abc` or `-n5` or `-vvv`)
                if len(tok) > 2 and tok[0] in self.prefix_chars and tok[1] not in self.prefix_chars:
                    prefix = tok[0]
                    rest = tok[1:]
                    pos = 0
                    matched_any = False
                    while pos < len(rest):
                        short_opt = prefix + rest[pos]
                        s_action = self._option_string_actions.get(short_opt)
                        if s_action is None:
                            if not matched_any:
                                extras.append(tok)
                                i += 1
                                break
                            raise _make_argument_error(None, f"unrecognized option: {short_opt}")
                        matched_any = True
                        pos += 1
                        if s_action.nargs == 0:
                            check_mutex(s_action)
                            record_seen(s_action)
                            s_action(self, namespace, None, short_opt)
                        else:
                            rem_attached = rest[pos:] if pos < len(rest) else None
                            i += 1
                            val, i = consume_option_values(s_action, short_opt, rem_attached, i)
                            check_mutex(s_action)
                            record_seen(s_action)
                            s_action(self, namespace, val, short_opt)
                            pos = len(rest)
                            break
                    else:
                        i += 1
                    continue

                # Unknown option
                extras.append(tok)
                i += 1
                continue

            # Positional token — check if it starts a subparser command!
            if subparser_action is not None:
                # Count how many non-subparser positionals come before subparser_action
                before_sub = []
                for p in positionals:
                    if p is subparser_action:
                        break
                    before_sub.append(p)
                if len(pos_tokens) >= len(before_sub):
                    # Consume subparser command + ALL remaining args for subparser!
                    sub_args = arg_strings[i:]
                    check_mutex(subparser_action)
                    record_seen(subparser_action)
                    subparser_action(self, namespace, sub_args, None)
                    sub_extras = getattr(namespace, _UNRECOGNIZED_ARGS_ATTR, None)
                    if sub_extras:
                        extras.extend(sub_extras)
                        setattr(namespace, _UNRECOGNIZED_ARGS_ATTR, [])
                    i = n
                    break

            pos_tokens.append(tok)
            i += 1

        # Match collected positional tokens against positional actions
        def _min_pos_tokens(act):
            if not act.required:
                return 0
            na = act.nargs
            if na is None or na == ONE_OR_MORE:
                return 1
            if isinstance(na, int):
                return na
            return 0

        p_idx = 0
        non_sub_positionals = [p for p in positionals if p.nargs != PARSER]
        for pos_action_idx, action in enumerate(non_sub_positionals):
            nargs = action.nargs
            remaining = len(pos_tokens) - p_idx
            min_after = 0
            for later in non_sub_positionals[pos_action_idx + 1 :]:
                min_after += _min_pos_tokens(later)

            if nargs is None:
                if remaining > min_after or (action.required and remaining > 0):
                    val = self._convert_value(action, pos_tokens[p_idx])
                    p_idx += 1
                    check_mutex(action)
                    record_seen(action)
                    action(self, namespace, val, None)
            elif nargs == OPTIONAL:
                if remaining > min_after:
                    val = self._convert_value(action, pos_tokens[p_idx])
                    p_idx += 1
                    check_mutex(action)
                    record_seen(action)
                    action(self, namespace, val, None)
            elif nargs == ZERO_OR_MORE:
                take = remaining - min_after
                if take < 0:
                    take = 0
                vals = [self._convert_value(action, t) for t in pos_tokens[p_idx : p_idx + take]]
                p_idx += take
                check_mutex(action)
                record_seen(action)
                action(self, namespace, vals, None)
            elif nargs == ONE_OR_MORE:
                take = remaining - min_after
                if take >= 1:
                    vals = [self._convert_value(action, t) for t in pos_tokens[p_idx : p_idx + take]]
                    p_idx += take
                    check_mutex(action)
                    record_seen(action)
                    action(self, namespace, vals, None)
            elif nargs == REMAINDER:
                vals = [self._convert_value(action, t) for t in pos_tokens[p_idx:]]
                p_idx = len(pos_tokens)
                check_mutex(action)
                record_seen(action)
                action(self, namespace, vals, None)
            elif isinstance(nargs, int):
                if remaining >= nargs:
                    vals = [self._convert_value(action, t) for t in pos_tokens[p_idx : p_idx + nargs]]
                    p_idx += nargs
                    check_mutex(action)
                    record_seen(action)
                    action(self, namespace, vals, None)
                elif p_idx < len(pos_tokens):
                    raise _make_argument_error(action, f"expected {nargs} argument(s)")

        if p_idx < len(pos_tokens):
            extras.extend(pos_tokens[p_idx:])

        # Convert string default values via action.type for unsupplied actions (CPython parity)
        for action in self._actions:
            if (
                action.dest is not SUPPRESS
                and action.type is not None
                and action not in seen_non_default_actions
                and hasattr(namespace, action.dest)
            ):
                default_val = getattr(namespace, action.dest)
                if isinstance(default_val, str) and default_val == action.default:
                    _ns_set(namespace, action.dest, self._convert_type(action, default_val))

        # Validate required arguments
        missing_required = []
        for action in self._actions:
            if action.required and action not in seen_actions:
                missing_required.append(_get_action_name(action))
        if missing_required:
            self.error(f"the following arguments are required: {', '.join(missing_required)}")

        # Validate required mutually exclusive groups
        for group in self._mutually_exclusive_groups:
            if group.required:
                if not any(a in seen_non_default_actions for a in group._group_actions):
                    names = " ".join(_get_action_name(a) for a in group._group_actions if a.help is not SUPPRESS)
                    self.error(f"one of the arguments {names} is required")

        return extras

    def format_usage(self):
        return self.formatter_class(prog=self.prog).format_usage(
            self.usage, self._actions, self._mutually_exclusive_groups
        )

    def format_help(self):
        return self.formatter_class(prog=self.prog).format_help(self)

    def print_usage(self, file=None):
        _write_stream(file or _sys.stdout, self.format_usage())

    def print_help(self, file=None):
        _write_stream(file or _sys.stdout, self.format_help())

    def exit(self, status=0, message=None):
        if message:
            _write_stream(_sys.stderr, message)
        if status is None:
            raise SystemExit("0")
        raise SystemExit(str(status))

    def error(self, message):
        self.print_usage(_sys.stderr)
        self.exit(2, f"{self.prog}: error: {message}\n")
