"""Types for secret bytes that refuse to be printed, logged, pickled or serialized.

The worst mistake this server can make is to leak a file key or a private key into a
log line, an error page, a database row or a JSON response it did not mean to send.
So secret bytes never travel as plain `bytes`: they are wrapped in these types, whose
repr/str/format are redacted and which raise on pickling and on bytes().

The raw value comes out only through a method with a deliberately long name, and
`keyrings/tests/test_secret_hygiene.py` checks where in the code those methods are called.
"""

import base64
import hmac


class RedactedSecret:
    __slots__ = ("_value",)
    expected_length: int | None = None

    def __init__(self, value: bytes):
        value = bytes(value)
        if self.expected_length is not None and len(value) != self.expected_length:
            raise ValueError(f"{type(self).__name__} must be {self.expected_length} bytes")
        self._value = value

    def __repr__(self) -> str:
        return f"<{type(self).__name__}: redacted>"

    __str__ = __repr__

    def __format__(self, format_spec: str) -> str:
        return repr(self)

    def __bytes__(self):
        raise TypeError(f"{type(self).__name__} cannot be converted to bytes")

    def __reduce__(self):
        raise TypeError(f"{type(self).__name__} must not be pickled")

    def __reduce_ex__(self, protocol):
        raise TypeError(f"{type(self).__name__} must not be pickled")

    def __eq__(self, other) -> bool:
        if type(other) is not type(self):
            return NotImplemented
        return hmac.compare_digest(self._value, other._value)

    __hash__ = None  # type: ignore[assignment]


class FileKey(RedactedSecret):
    """The 16-byte age file key that the server unwraps for a client."""

    __slots__ = ()
    expected_length = 16

    def expose_for_unwrap_response(self) -> str:
        """Base64 of the file key, for the one JSON field of a successful unwrap."""
        return base64.b64encode(self._value).decode("ascii")


class MasterKey(RedactedSecret):
    """The server's master key, from CLANKERKEYS_MASTER_KEY."""

    __slots__ = ()
    expected_length = 32

    def expose_for_key_derivation(self) -> bytes:
        return self._value


class KeyringScalar(RedactedSecret):
    """A keyring's X25519 private scalar."""

    __slots__ = ()
    expected_length = 32

    def expose_for_crypto(self) -> bytes:
        return self._value
