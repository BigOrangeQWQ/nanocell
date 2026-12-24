"""email policy definitions (`compat32`, `default`, `SMTP`, `SMTPUTF8`, `HTTP`, `strict`)."""

__all__ = [
    "Compat32",
    "EmailPolicy",
    "HTTP",
    "Policy",
    "SMTP",
    "SMTPUTF8",
    "compat32",
    "default",
    "strict",
]


class Policy:
    def __init__(
        self,
        *,
        max_line_length=78,
        linesep="\n",
        cte_type="8bit",
        raise_on_defect=False,
        mangle_from_=False,
        utf8=False,
        message_factory=None,
    ):
        self.max_line_length = max_line_length
        self.linesep = linesep
        self.cte_type = cte_type
        self.raise_on_defect = raise_on_defect
        self.mangle_from_ = mangle_from_
        self.utf8 = utf8
        self.message_factory = message_factory

    def clone(self, **kwargs):
        params = {
            "max_line_length": self.max_line_length,
            "linesep": self.linesep,
            "cte_type": self.cte_type,
            "raise_on_defect": self.raise_on_defect,
            "mangle_from_": self.mangle_from_,
            "utf8": self.utf8,
            "message_factory": self.message_factory,
        }
        params.update(kwargs)
        return type(self)(**params)


class Compat32(Policy):
    def __init__(self, **kwargs):
        kwargs.setdefault("mangle_from_", True)
        Policy.__init__(self, **kwargs)


class EmailPolicy(Policy):
    def __init__(self, **kwargs):
        kwargs.setdefault("utf8", False)
        kwargs.setdefault("mangle_from_", False)
        Policy.__init__(self, **kwargs)


compat32 = Compat32()
default = EmailPolicy()
SMTP = default.clone(linesep="\r\n")
SMTPUTF8 = SMTP.clone(utf8=True)
HTTP = default.clone(linesep="\r\n", max_line_length=None)
strict = default.clone(raise_on_defect=True)
