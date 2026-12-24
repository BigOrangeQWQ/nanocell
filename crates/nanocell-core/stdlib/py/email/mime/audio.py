"""Class representing audio/* type MIME documents (`MIMEAudio`)."""

from email import encoders as _encoders
from email.mime.nonmultipart import MIMENonMultipart

__all__ = ["MIMEAudio"]


def _guess_audio_subtype(data):
    if not isinstance(data, bytes):
        return None
    if data.startswith(b"RIFF") and data[8:12] == b"WAVE":
        return "wav"
    if data.startswith((b"ID3", b"\xff\xfb", b"\xff\xf3", b"\xff\xf2")):
        return "mpeg"
    if data.startswith(b"OggS"):
        return "ogg"
    if data.startswith(b"fLaC"):
        return "flac"
    return None


class MIMEAudio(MIMENonMultipart):
    """Class for generating audio/* type MIME documents."""

    def __init__(self, _audiodata, _subtype=None, _encoder=_encoders.encode_base64, *, policy=None, **_params):
        if _subtype is None:
            _subtype = _guess_audio_subtype(_audiodata)
        if _subtype is None:
            raise TypeError("Could not guess audio MIME subtype")
        MIMENonMultipart.__init__(self, "audio", _subtype, policy=policy, **_params)
        self.set_payload(_audiodata)
        _encoder(self)
