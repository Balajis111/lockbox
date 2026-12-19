import base64
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from lockbox import cli, passwords, totp, vault as vault_module
from lockbox.filelock import exclusive_lock
from lockbox.vault import (
    Entry,
    UnlockError,
    Vault,
    VaultConflictError,
    VaultError,
    VaultFormatError,
)

MASTER = "violet-tractor-bakes-moon"
FAST_KDF = {"name": "argon2id", "time": 1, "memory_kib": 8 * 1024, "lanes": 1}


class VaultCase(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        patch = mock.patch.object(vault_module, "DEFAULT_KDF", FAST_KDF)
        patch.start()
        self.addCleanup(patch.stop)
        self.path = Path(folder.name) / "vault.json"
        self.vault = Vault.create(self.path, MASTER)

    def document(self):
        return json.loads(self.path.read_text())


class StorageTests(VaultCase):
    def test_round_trip(self):
        self.vault.add(Entry("Mail", "me@example.com", "pässwörd-🔑", "https://example.com", "note"))
        self.assertEqual(Vault.open(self.path, MASTER).entries, self.vault.entries)

    def test_nothing_readable_on_disk(self):
        self.vault.add(Entry("SecretBank", "visible-user", "visible-pass", "visible-url", "visible-note"))
        raw = self.path.read_bytes() + base64.b64decode(self.document()["ciphertext"])
        for text in (b"SecretBank", b"visible", MASTER.encode()):
            self.assertNotIn(text, raw)

    def test_create_refuses_to_overwrite(self):
        before = self.path.read_bytes()
        with self.assertRaises(VaultError):
            Vault.create(self.path, MASTER)
        self.assertEqual(self.path.read_bytes(), before)

    def test_short_master_is_rejected(self):
        with self.assertRaises(VaultError):
            Vault.create(self.path.with_name("other.json"), "short")

    def test_update_tracks_password_changes_only(self):
        entry = self.vault.add(Entry("A", password="one", password_changed=1.0))
        self.assertEqual(self.vault.update(entry.id, title="B").password_changed, 1.0)
        self.assertGreater(self.vault.update(entry.id, password="two").password_changed, 1.0)

    def test_delete(self):
        entry = self.vault.add(Entry("A"))
        self.vault.delete(entry.id)
        self.assertEqual(Vault.open(self.path, MASTER).entries, [])

    def test_failed_write_keeps_old_vault_and_memory(self):
        self.vault.add(Entry("Kept"))
        before = self.path.read_bytes()
        with mock.patch("lockbox.vault.os.replace", side_effect=OSError("disk error")):
            with self.assertRaises(OSError):
                self.vault.add(Entry("Lost"))
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual([e.title for e in self.vault.entries], ["Kept"])
        self.assertEqual([n for n in os.listdir(self.path.parent) if n.startswith(".lockbox-")], [])

    def test_second_writer_does_not_silently_win(self):
        other = Vault.open(self.path, MASTER)
        other.add(Entry("From elsewhere"))
        with self.assertRaises(VaultConflictError):
            self.vault.add(Entry("Mine"))
        self.assertEqual([e.title for e in Vault.open(self.path, MASTER).entries], ["From elsewhere"])


    def test_simultaneous_saves_never_lose_a_change(self):
        # Slow down writing, so both saves are past the conflict check together
        # unless something makes them take turns.
        write = Vault._write_atomically

        def slow_write(vault, raw):
            time.sleep(0.3)
            write(vault, raw)

        vaults = {name: Vault.open(self.path, MASTER) for name in ("first", "second")}
        saved, refused = [], []

        def add(name):
            try:
                vaults[name].add(Entry(name))
                saved.append(name)
            except VaultConflictError:
                refused.append(name)

        with mock.patch.object(Vault, "_write_atomically", slow_write):
            threads = [threading.Thread(target=add, args=(name,)) for name in vaults]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
        self.assertEqual((len(saved), len(refused)), (1, 1))
        self.assertEqual([e.title for e in Vault.open(self.path, MASTER).entries], saved)

    def test_save_gives_up_when_the_lock_stays_held(self):
        before = self.path.read_bytes()
        lock = self.path.with_name("vault.json.lock")
        with mock.patch.object(vault_module, "LOCK_TIMEOUT_SECONDS", 0.2), exclusive_lock(lock, 0):
            with self.assertRaisesRegex(VaultError, "Another program"):
                self.vault.add(Entry("A"))
        self.assertEqual(self.path.read_bytes(), before)
        self.vault.add(Entry("A"))  # works again once released

    def test_lock_is_released_when_its_owner_crashes(self):
        lock = self.path.with_name("vault.json.lock")
        script = (
            "import os, sys; from pathlib import Path; from lockbox.filelock import exclusive_lock\n"
            "with exclusive_lock(Path(sys.argv[1]), 0): print('held', flush=True); sys.stdin.read()"
        )
        root = Path(vault_module.__file__).parents[1]
        with subprocess.Popen([sys.executable, "-c", script, str(lock)], cwd=root,
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE) as owner:
            self.assertEqual(owner.stdout.readline().strip(), b"held")
            with self.assertRaises(TimeoutError), exclusive_lock(lock, 0):
                pass
            owner.kill()
        self.vault.add(Entry("A"))

    def test_version_1_vault_opens_and_is_upgraded_on_save(self):
        # Rebuild a file exactly as version 1 wrote it: no totp field.
        old_fields = vault_module.asdict

        def without_totp(entry):
            return {k: v for k, v in old_fields(entry).items() if k != "totp"}

        self.path.unlink()
        with mock.patch.object(vault_module, "VERSION", 1), \
                mock.patch.object(vault_module, "asdict", without_totp):
            Vault.create(self.path, MASTER).add(Entry("Old", password="secret"))
        self.assertEqual(self.document()["header"]["version"], 1)

        opened = Vault.open(self.path, MASTER)
        self.assertEqual((opened.entries[0].password, opened.entries[0].totp), ("secret", ""))
        opened.update(opened.entries[0].id, totp="JBSWY3DPEHPK3PXP")
        self.assertEqual(self.document()["header"]["version"], 2)
        self.assertEqual(Vault.open(self.path, MASTER).entries[0].totp, "JBSWY3DPEHPK3PXP")

    def test_unknown_version_is_refused(self):
        document = self.document()
        document["header"]["version"] = 3
        self.path.write_text(json.dumps(document))
        with self.assertRaises(VaultFormatError):
            Vault.open(self.path, MASTER)


class AttackTests(VaultCase):
    def test_wrong_master(self):
        with self.assertRaises(UnlockError):
            Vault.open(self.path, MASTER + "x")

    def test_any_modified_field_is_detected(self):
        self.vault.add(Entry("A", password="secret"))
        original = self.path.read_text()

        def flip(holder, name):
            data = bytearray(base64.b64decode(holder[name]))
            data[0] ^= 1
            holder[name] = base64.b64encode(data).decode()

        cases = {
            "ciphertext": lambda d: flip(d, "ciphertext"),
            "nonce": lambda d: flip(d, "nonce"),
            "salt": lambda d: flip(d["header"]["kdf"], "salt"),
            "kdf cost": lambda d: d["header"]["kdf"].update(time=2),
            "version": lambda d: d["header"].update(version=1),
            "added header field": lambda d: d["header"].update(extra=1),
        }
        for name, change in cases.items():
            with self.subTest(name):
                document = json.loads(original)
                change(document)
                self.path.write_text(json.dumps(document))
                with self.assertRaises(UnlockError):
                    Vault.open(self.path, MASTER)

    def test_hostile_files_are_rejected_before_key_derivation(self):
        huge = self.document()
        huge["header"]["kdf"]["memory_kib"] = 2**31
        wrong_type = self.document()
        wrong_type["header"]["kdf"]["time"] = "3"
        cases = [json.dumps(huge), json.dumps(wrong_type), "{}", "[]", "not json", "\xff"]
        with mock.patch.object(vault_module, "hash_secret_raw") as derive:
            for raw in cases:
                with self.subTest(raw[:20]):
                    self.path.write_text(raw, encoding="latin-1")
                    with self.assertRaises(VaultFormatError):
                        Vault.open(self.path, MASTER)
            derive.assert_not_called()

    def test_every_save_uses_a_fresh_nonce(self):
        nonces = set()
        for _ in range(50):
            self.vault.save()
            nonces.add(self.document()["nonce"])
        self.assertEqual(len(nonces), 50)

    def test_change_master(self):
        self.vault.add(Entry("A", password="secret"))
        old_salt = self.document()["header"]["kdf"]["salt"]
        self.vault.change_master("another-long-master")
        self.assertNotEqual(self.document()["header"]["kdf"]["salt"], old_salt)
        self.assertEqual(Vault.open(self.path, "another-long-master").entries[0].password, "secret")
        with self.assertRaises(UnlockError):
            Vault.open(self.path, MASTER)

    def test_secrets_stay_out_of_repr(self):
        text = repr(Entry("A", password="hunter2", notes="my-pin", totp="MYKEY"))
        self.assertNotIn("MYKEY", text)
        self.assertNotIn("hunter2", text)
        self.assertNotIn("my-pin", text)


class PasswordTests(unittest.TestCase):
    def test_generate(self):
        for length in (8, 20, 128):
            password = passwords.generate(length)
            self.assertEqual(len(password), length)
            self.assertTrue(any(c in passwords.SYMBOLS for c in password))
        self.assertTrue(passwords.generate(20, symbols=False).isalnum())
        with self.assertRaises(ValueError):
            passwords.generate(4)

    def test_strength(self):
        for weak in ("password", "P@ssw0rd123", "qwerty12345", "aaaaaaaaaaaaaaaa", ""):
            with self.subTest(weak):
                self.assertLess(passwords.strength(weak).bits, passwords.WEAK_BELOW_BITS)
        phrase = passwords.strength("correct horse battery staple")
        self.assertEqual((phrase.label, phrase.advice), ("Fair", ()))
        self.assertEqual(passwords.strength("xT9!vLq2#Rm7@Wz4$Kp8").label, "Excellent")

    def test_breach_check_sends_only_hash_prefix(self):
        # SHA-1("password") = 5BAA6 1E4C9B93F3F0682250B6CF8331B7EE68FD8
        response = mock.MagicMock()
        response.__enter__.return_value.read.return_value = (
            b"0000000000000000000000000000000000A:0\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:42"
        )
        with mock.patch("urllib.request.urlopen", return_value=response) as urlopen:
            self.assertEqual(passwords.breach_count("password"), 42)
            self.assertEqual(passwords.breach_count("something else"), 0)
        self.assertEqual(urlopen.call_args_list[0].args[0].full_url, passwords.BREACH_API + "5BAA6")

    def test_audit(self):
        shared, now = "xT9!vLq2#Rm7@Wz4$Kp8", 1_000 * 86400
        entries = [
            Entry("A", password=shared, password_changed=now),
            Entry("B", password=shared, password_changed=now),
            Entry("Old", password=shared + "o", password_changed=now - 400 * 86400),
            Entry("Weak", password="password", password_changed=now),
            Entry("Fine", password=shared + "f", password_changed=now),
        ]
        found = {(f.entry.title, f.problem) for f in passwords.audit(entries, now)}
        self.assertEqual(
            found,
            {
                ("A", "Same password as B"),
                ("B", "Same password as A"),
                ("Old", "Not changed for 400 days"),
                ("Weak", "Very weak password"),
            },
        )


class TotpTests(unittest.TestCase):
    def test_rfc_6238_vectors(self):
        # The official test values from RFC 6238, appendix B.
        seed = b"1234567890" * 7
        expected = {
            59: ("94287082", "46119246", "90693936"),
            1111111109: ("07081804", "68084774", "25091201"),
            1111111111: ("14050471", "67062674", "99943326"),
            1234567890: ("89005924", "91819424", "93441116"),
            2000000000: ("69279037", "90698825", "38618901"),
            20000000000: ("65353130", "77737706", "47863826"),
        }
        for at, codes in expected.items():
            for (algorithm, size), code in zip((("SHA1", 20), ("SHA256", 32), ("SHA512", 64)), codes):
                with self.subTest(at=at, algorithm=algorithm):
                    self.assertEqual(totp.Totp(seed[:size], 8, 30, algorithm).code(at), code)

    def test_key_formats(self):
        key = totp.parse("JBSWY3DPEHPK3PXP")
        self.assertEqual(key.key, b"Hello!\xde\xad\xbe\xef")
        self.assertEqual(totp.parse(" jbsw y3dp-ehpk 3pxp "), key)
        self.assertEqual(totp.parse("otpauth://totp/Site:me?secret=JBSWY3DPEHPK3PXP&issuer=Site"), key)
        custom = totp.parse("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=8&period=60&algorithm=sha256")
        self.assertEqual((custom.digits, custom.period, custom.algorithm), (8, 60, "SHA256"))

    def test_bad_keys_are_rejected(self):
        good = "secret=JBSWY3DPEHPK3PXP"
        for text in ("", "not base32!", "A", "ключ", "otpauth://totp/x", f"otpauth://hotp/x?{good}",
                     f"otpauth://totp/x?{good}&period=0", f"otpauth://totp/x?{good}&digits=99",
                     f"otpauth://totp/x?{good}&digits=six", f"otpauth://totp/x?{good}&algorithm=MD5"):
            with self.subTest(text), self.assertRaises(ValueError):
                totp.parse(text)

    def test_seconds_left(self):
        key = totp.parse("JBSWY3DPEHPK3PXP")
        self.assertEqual([key.seconds_left(t) for t in (0, 29.9, 30)], [30, 1, 30])
        self.assertEqual(key.code(0), key.code(29.9))
        self.assertNotEqual(key.code(29.9), key.code(30))


class CliTests(VaultCase):
    def run_cli(self, *args, typed=(MASTER,)):
        with mock.patch("getpass.getpass", side_effect=list(typed)), mock.patch("builtins.print") as out:
            code = cli.main(["--vault", str(self.path), *args])
        return code, "\n".join(str(call.args[0]) for call in out.call_args_list if call.args)

    def test_add_list_get(self):
        self.assertEqual(self.run_cli("add", "Mail", "-u", "me", typed=(MASTER, "s3cret-value"))[0], 0)
        _, listing = self.run_cli("list")
        self.assertIn("Mail", listing)
        self.assertNotIn("s3cret-value", listing)
        self.assertIn("s3cret-value", self.run_cli("get", "mail", "--show")[1])

    def test_wrong_master_is_a_clean_error(self):
        code, output = self.run_cli("list", typed=("wrong",))
        self.assertEqual(code, 1)
        self.assertIn("Wrong master password", output)

    def test_two_factor_code(self):
        self.vault.add(Entry("Mail", password="x"))
        self.assertEqual(self.run_cli("code", "Mail")[0], 1)
        self.assertEqual(self.run_cli("code", "Mail", "--set", typed=(MASTER, "bad!"))[0], 1)
        self.assertEqual(Vault.open(self.path, MASTER).entries[0].totp, "")
        with mock.patch("time.time", return_value=59):
            code, output = self.run_cli("code", "Mail", "--set",
                                        typed=(MASTER, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"))
        self.assertEqual((code, output[:6]), (0, "287082"))

    def test_weak_master_is_refused(self):
        self.path.unlink()
        self.assertEqual(self.run_cli("init", typed=("password1234",) * 2)[0], 1)
        self.assertFalse(self.path.exists())


if __name__ == "__main__":
    unittest.main()
