"""Authenticated encryption for a trusted gateway's isolated secret slots."""

from base64 import b64encode, urlsafe_b64encode
from urllib.parse import quote


class SecretUnavailable(RuntimeError):
    pass


class SecretVault:
    def __init__(self, key):
        try:
            from cryptography.fernet import Fernet

            self._cipher = Fernet(key)
        except Exception:
            raise SecretUnavailable("encrypted vault unavailable") from None
        self._sealed = {}

    def put(self, name, value):
        if (
            type(name) is not str
            or not name
            or type(value) is not str
            or len(value) < 8
        ):
            raise SecretUnavailable("invalid secret provisioning")
        self._sealed[name] = self._cipher.encrypt(value.encode("utf8"))

    def inject(self, names):
        try:
            return {
                name: self._cipher.decrypt(self._sealed[name]).decode("utf8")
                for name in names
            }
        except Exception:
            raise SecretUnavailable("required encrypted secret unavailable") from None

    def contains_secret(self, data):
        # Inspect decoded JSON strings and field names so JSON escaping cannot hide a value.
        from hub.orchestrator.schemas import encode, parse

        variants = set()
        for value in self.inject(self._sealed).values():
            raw = value.encode("utf8")
            variants.update(
                (
                    value,
                    quote(value, safe=""),
                    raw.hex(),
                    b64encode(raw).decode(),
                    b64encode(raw).decode().rstrip("="),
                    urlsafe_b64encode(raw).decode(),
                    urlsafe_b64encode(raw).decode().rstrip("="),
                )
            )

        def found(item):
            if type(item) is str:
                return any(value in item for value in variants)
            if type(item) is dict:
                return any(found(key) or found(val) for key, val in item.items())
            if type(item) in (list, tuple):
                return any(found(val) for val in item)
            return False

        return found(parse(encode(data)))
