"""Password-based key derivation.

Primary: Argon2id via argon2-cffi (the reference implementation).
Fallback: scrypt via the standard library, used only when argon2-cffi is not
installed. Both are memory-hard. The vault header records exactly which was
used and with which parameters, so a vault created on one machine opens on the
other, and parameters cannot be silently downgraded (the header is
authenticated as AAD).
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, asdict
from typing import Any, Dict, Tuple

from .errors import KDFUnavailableError, VaultFormatError

try:  # pragma: no cover - availability depends on the install
    from argon2.low_level import Type as _Argon2Type, hash_secret_raw as _argon2_raw
    from argon2.exceptions import HashingError as _Argon2Error

    ARGON2_AVAILABLE = True
except Exception:  # pragma: no cover
    ARGON2_AVAILABLE = False

SALT_LEN = 16
KEY_LEN = 32

# RFC 9106's second recommended option (t=3, p=4) with four times its memory.
# Memory is what makes guessing on a GPU expensive; the four lanes let a normal
# CPU fill it in about 0.2 s.
ARGON2_DEFAULTS = {"memory_kib": 262144, "iterations": 3, "parallelism": 4}
SCRYPT_DEFAULTS = {"n": 131072, "r": 8, "p": 1}

# The header is read before anything can be authenticated, so a damaged or
# hostile file must not be able to ask for all the memory in the machine.
_MEMORY_MAX = 4 * 1024 * 1024 * 1024
_PASSES_MAX = 64
_LANES_MAX = 64


@dataclass(frozen=True)
class KDFParams:
    algorithm: str  # "argon2id" | "scrypt"
    salt: bytes
    params: Dict[str, int]

    def to_header(self) -> Dict[str, Any]:
        return {
            "algorithm": self.algorithm,
            "salt": self.salt.hex(),
            "params": dict(self.params),
        }

    @staticmethod
    def from_header(d: Dict[str, Any]) -> "KDFParams":
        try:
            parsed = KDFParams(
                algorithm=str(d["algorithm"]),
                salt=bytes.fromhex(d["salt"]),
                params={str(k): int(v) for k, v in dict(d["params"]).items()},
            )
            memory, passes, lanes = parsed._cost()
            if parsed.algorithm == "scrypt" and parsed.params["n"].bit_count() != 1:
                raise ValueError("scrypt N must be a power of two")
        except (KeyError, TypeError, ValueError) as exc:
            raise VaultFormatError("corrupt key derivation settings") from exc
        if not (0 < memory <= _MEMORY_MAX and 0 < passes <= _PASSES_MAX
                and 0 < lanes <= _LANES_MAX):
            raise VaultFormatError("key derivation settings are out of range")
        return parsed

    def _cost(self) -> Tuple[int, int, int]:
        """(memory in bytes, passes over it, lanes)."""
        p = self.params
        if self.algorithm == "argon2id":
            return p["memory_kib"] * 1024, p["iterations"], p["parallelism"]
        if self.algorithm == "scrypt":
            return 128 * p["n"] * p["r"], p["p"], 1
        raise KDFUnavailableError(f"unknown KDF: {self.algorithm!r}")

    def is_weaker_than_default(self) -> bool:
        """Whether today's defaults for the same algorithm cost more to guess.

        The algorithm is never switched: a scrypt vault may belong to a machine
        without argon2-cffi, which could not open it afterwards.
        """
        defaults = ARGON2_DEFAULTS if self.algorithm == "argon2id" else SCRYPT_DEFAULTS
        memory, passes, _ = self._cost()
        want_memory, want_passes, _ = KDFParams(self.algorithm, b"", defaults)._cost()
        return memory <= want_memory and memory * passes < want_memory * want_passes

    def renewed(self) -> "KDFParams":
        """Today's defaults for the same algorithm, with a fresh salt."""
        from .crypto import random_bytes

        defaults = ARGON2_DEFAULTS if self.algorithm == "argon2id" else SCRYPT_DEFAULTS
        return KDFParams(self.algorithm, random_bytes(SALT_LEN), dict(defaults))


def default_params() -> KDFParams:
    from .crypto import random_bytes

    if ARGON2_AVAILABLE:
        return KDFParams("argon2id", random_bytes(SALT_LEN), dict(ARGON2_DEFAULTS))
    return KDFParams("scrypt", random_bytes(SALT_LEN), dict(SCRYPT_DEFAULTS))


def derive(password: bytes, kp: KDFParams) -> bytearray:
    """Derive a 32-byte key. Returns a bytearray so it can be wiped."""
    if not isinstance(password, (bytes, bytearray)):
        raise TypeError("password must be bytes")
    if len(kp.salt) < 8:
        raise ValueError("salt too short")

    if kp.algorithm == "argon2id":
        if not ARGON2_AVAILABLE:
            raise KDFUnavailableError(
                "This vault uses Argon2id; install argon2-cffi to open it."
            )
        try:
            raw = _argon2_raw(
                secret=bytes(password),
                salt=kp.salt,
                time_cost=int(kp.params["iterations"]),
                memory_cost=int(kp.params["memory_kib"]),
                parallelism=int(kp.params["parallelism"]),
                hash_len=KEY_LEN,
                type=_Argon2Type.ID,
            )
        except _Argon2Error as exc:  # in practice, the memory was not available
            raise KDFUnavailableError(f"key derivation failed: {exc}") from exc
    elif kp.algorithm == "scrypt":
        raw = hashlib.scrypt(
            bytes(password),
            salt=kp.salt,
            n=int(kp.params["n"]),
            r=int(kp.params["r"]),
            p=int(kp.params["p"]),
            dklen=KEY_LEN,
            # OpenSSL needs a little over 128*N*r, plus 128*r for each lane.
            maxmem=2 * kp._cost()[0] + 1024 * 1024,
        )
    else:
        raise KDFUnavailableError(f"unknown KDF: {kp.algorithm!r}")
    return bytearray(raw)


def describe(kp: KDFParams) -> str:
    if kp.algorithm == "argon2id":
        p = kp.params
        return (
            f"Argon2id  m={p['memory_kib'] // 1024} MiB  t={p['iterations']}  "
            f"p={p['parallelism']}"
        )
    p = kp.params
    return f"scrypt  N={p['n']}  r={p['r']}  p={p['p']}"


def benchmark(kp: KDFParams | None = None) -> float:
    """Seconds to derive one key with the given parameters (local only)."""
    import time

    kp = kp or default_params()
    start = time.perf_counter()
    derive(b"benchmark-password", kp)
    return time.perf_counter() - start
