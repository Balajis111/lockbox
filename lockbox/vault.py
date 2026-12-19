"""Encrypted vault: key derivation, authenticated encryption and storage.

File layout (JSON):
    header      format name, version, Argon2id parameters and salt (not secret)
    nonce       fresh 96-bit value for every save
    ciphertext  AES-256-GCM over the JSON list of entries

The header is passed to AES-GCM as associated data, so editing any part of the
file, including the parts stored in the clear, makes decryption fail.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import tempfile
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .filelock import exclusive_lock

FORMAT = "lockbox"
VERSION = 2  # 2 added two-factor keys
READABLE_VERSIONS = (1, 2)
KEY_BYTES = 32
SALT_BYTES = 16
NONCE_BYTES = 12
MIN_MASTER_LENGTH = 12
LOCK_TIMEOUT_SECONDS = 5

# RFC 9106's second recommended option (3 passes, 4 lanes) with 256 MiB instead of
# 64 MiB, so every guess costs an attacker four times the memory.
DEFAULT_KDF = {"name": "argon2id", "time": 3, "memory_kib": 256 * 1024, "lanes": 4}

# Limits on parameters read from disk. A tampered file must not be able to make
# us allocate huge amounts of memory or run for hours before it is rejected.
KDF_LIMITS = {"time": (1, 20), "memory_kib": (8 * 1024, 1024 * 1024), "lanes": (1, 16)}


class VaultError(Exception):
    """Base class for errors that are safe to show to the user."""


class UnlockError(VaultError):
    """Wrong master password or modified file. The two cannot be told apart."""


class VaultFormatError(VaultError):
    """The file is not a vault this version can read."""


class VaultConflictError(VaultError):
    """Another program changed the file after we opened it."""


@dataclass
class Entry:
    title: str
    username: str = ""
    password: str = field(default="", repr=False)
    url: str = ""
    notes: str = field(default="", repr=False)
    id: str = field(default_factory=lambda: uuid.uuid4().hex)
    created: float = field(default_factory=time.time)
    password_changed: float = field(default_factory=time.time)
    totp: str = field(default="", repr=False)  # Base32 key or otpauth:// address


def default_path() -> Path:
    override = os.environ.get("LOCKBOX_PATH")
    return Path(override) if override else Path.home() / ".lockbox" / "vault.json"


def _derive_key(master: str, kdf: dict) -> bytes:
    return hash_secret_raw(
        secret=master.encode("utf-8"),
        salt=base64.b64decode(kdf["salt"]),
        time_cost=kdf["time"],
        memory_cost=kdf["memory_kib"],
        parallelism=kdf["lanes"],
        hash_len=KEY_BYTES,
        type=Type.ID,
    )


def _associated_data(header: dict) -> bytes:
    return json.dumps(header, sort_keys=True, separators=(",", ":")).encode()


def _new_header() -> dict:
    salt = base64.b64encode(os.urandom(SALT_BYTES)).decode()
    return {"format": FORMAT, "version": VERSION, "kdf": {**DEFAULT_KDF, "salt": salt}}


def _check_master(master: str) -> None:
    if len(master) < MIN_MASTER_LENGTH:
        raise VaultError(f"Use a master password of at least {MIN_MASTER_LENGTH} characters.")


def _parse(raw: bytes) -> tuple[dict, bytes, bytes]:
    """Validate the untrusted file contents before doing any work with them."""
    try:
        document = json.loads(raw)
        header = document["header"]
        if header["format"] != FORMAT or header["version"] not in READABLE_VERSIONS:
            raise ValueError("unsupported format or version")
        kdf = header["kdf"]
        if kdf["name"] != "argon2id":
            raise ValueError("unsupported key derivation function")
        for name, (low, high) in KDF_LIMITS.items():
            if type(kdf[name]) is not int or not low <= kdf[name] <= high:
                raise ValueError(f"{name} is out of range")
        if len(base64.b64decode(kdf["salt"], validate=True)) != SALT_BYTES:
            raise ValueError("bad salt length")
        nonce = base64.b64decode(document["nonce"], validate=True)
        if len(nonce) != NONCE_BYTES:
            raise ValueError("bad nonce length")
        return header, nonce, base64.b64decode(document["ciphertext"], validate=True)
    except (ValueError, KeyError, TypeError) as error:
        raise VaultFormatError(f"Not a readable Lockbox vault: {error}") from error


class Vault:
    """An unlocked vault. Use Vault.create or Vault.open to get one."""

    def __init__(self, path: Path, header: dict, key: bytes, entries: list[Entry]):
        self.path = path
        self._header = header
        self._key = key
        self.entries = entries
        self._disk_hash: str | None = None

    @classmethod
    def create(cls, path: Path, master: str) -> Vault:
        path = Path(path)
        _check_master(master)
        if path.exists():
            raise VaultError(f"A vault already exists at {path}.")
        header = _new_header()
        vault = cls(path, header, _derive_key(master, header["kdf"]), [])
        vault.save()
        return vault

    @classmethod
    def open(cls, path: Path, master: str) -> Vault:
        path = Path(path)
        try:
            raw = path.read_bytes()
        except FileNotFoundError:
            raise VaultError(f"No vault found at {path}.") from None
        header, nonce, ciphertext = _parse(raw)
        key = _derive_key(master, header["kdf"])
        try:
            plaintext = AESGCM(key).decrypt(nonce, ciphertext, _associated_data(header))
        except InvalidTag:
            raise UnlockError("Wrong master password, or the vault file was modified.") from None
        vault = cls(path, header, key, [Entry(**item) for item in json.loads(plaintext)])
        vault._disk_hash = hashlib.sha256(raw).hexdigest()
        return vault

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        lock_path = self.path.with_name(self.path.name + ".lock")
        # The lock covers both the conflict check and the write. Without it another
        # program could save between the two, and its change would be lost.
        try:
            with exclusive_lock(lock_path, LOCK_TIMEOUT_SECONDS):
                self._check_for_conflict()
                self._encrypt_and_write()
        except TimeoutError:
            raise VaultError("Another program is using the vault. Try again in a moment.") from None

    def _encrypt_and_write(self) -> None:
        # Saving upgrades older vaults, so a program that does not know about the
        # newer fields refuses the file instead of failing on it or dropping them.
        self._header = {**self._header, "version": VERSION}
        nonce = os.urandom(NONCE_BYTES)
        plaintext = json.dumps([asdict(entry) for entry in self.entries]).encode()
        ciphertext = AESGCM(self._key).encrypt(nonce, plaintext, _associated_data(self._header))
        raw = json.dumps(
            {
                "header": self._header,
                "nonce": base64.b64encode(nonce).decode(),
                "ciphertext": base64.b64encode(ciphertext).decode(),
            },
            indent=2,
        ).encode()
        self._write_atomically(raw)
        self._disk_hash = hashlib.sha256(raw).hexdigest()

    def change_master(self, new_master: str) -> None:
        """Re-encrypt everything under a key from a new password and new salt."""
        _check_master(new_master)
        old = self._header, self._key
        self._header = _new_header()
        self._key = _derive_key(new_master, self._header["kdf"])
        try:
            self.save()
        except BaseException:
            self._header, self._key = old
            raise

    # Every change is saved at once, and undone in memory if saving fails, so
    # what the user sees always matches what is on disk.

    def add(self, entry: Entry) -> Entry:
        self._commit([*self.entries, entry])
        return entry

    def update(self, entry_id: str, **changes: str) -> Entry:
        current = self.get(entry_id)
        values = {**asdict(current), **changes}
        if values["password"] != current.password:
            values["password_changed"] = time.time()
        updated = Entry(**values)
        self._commit([updated if e.id == entry_id else e for e in self.entries])
        return updated

    def delete(self, entry_id: str) -> None:
        self.get(entry_id)
        self._commit([e for e in self.entries if e.id != entry_id])

    def get(self, entry_id: str) -> Entry:
        for entry in self.entries:
            if entry.id == entry_id:
                return entry
        raise VaultError("That entry no longer exists.")

    def search(self, text: str = "") -> list[Entry]:
        text = text.casefold()
        found = [
            e for e in self.entries if text in f"{e.title}\n{e.username}\n{e.url}".casefold()
        ]
        return sorted(found, key=lambda e: e.title.casefold())

    def _commit(self, entries: list[Entry]) -> None:
        previous, self.entries = self.entries, entries
        try:
            self.save()
        except BaseException:
            self.entries = previous
            raise

    def _check_for_conflict(self) -> None:
        try:
            on_disk = hashlib.sha256(self.path.read_bytes()).hexdigest()
        except FileNotFoundError:
            on_disk = None
        if on_disk != self._disk_hash:
            raise VaultConflictError(
                "The vault file changed since it was unlocked. Lock and unlock it, then try again."
            )

    def _write_atomically(self, raw: bytes) -> None:
        """Write a temporary file, then swap it in, so a crash cannot leave half a vault."""
        # mkstemp creates the file readable by the owner only (on POSIX).
        handle, temporary = tempfile.mkstemp(dir=self.path.parent, prefix=".lockbox-")
        try:
            with os.fdopen(handle, "wb") as file:
                file.write(raw)
                file.flush()
                os.fsync(file.fileno())
            os.replace(temporary, self.path)
        except BaseException:
            Path(temporary).unlink(missing_ok=True)
            raise
