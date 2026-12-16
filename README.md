# Lockbox

A password manager that keeps everything in one encrypted file on your own computer. It has a desktop app and a command line tool, written in Python.

![The vault screen](docs/vault.png)

> This is a learning project and has not been independently audited. For passwords you depend on, use an established manager.

## Features

- Vault encrypted with AES-256-GCM, using a key derived from the master password with Argon2id
- Detection of any change to the vault file
- Random password generator and strength estimate
- Audit for weak, reused and old passwords
- Optional breach check that never sends the password or its full hash
- Automatic lock after 5 minutes without activity, and clipboard clearing after 20 seconds

| Add a password | Audit |
| --- | --- |
| ![Add dialog](docs/add.png) | ![Audit dialog](docs/audit.png) |

## Getting started

Requires Python 3.10 or newer. On Linux, Tkinter may need a separate package such as `python3-tk`.

```
pip install -r requirements.txt
python -m lockbox
```

The vault is stored at `.lockbox/vault.json` in your home folder. Use `--vault FILE` or the `LOCKBOX_PATH` environment variable to change that.

### Command line

```
python -m lockbox init                          create a vault
python -m lockbox add GitHub -u me --generate   store a generated password
python -m lockbox get GitHub                    copy it to the clipboard
python -m lockbox list                          list entries
python -m lockbox audit                         find weak, reused and old passwords
python -m lockbox check --breach                rate a password and look it up in breaches
python -m lockbox passwd                        change the master password
```

After `pip install .`, the same commands work as `lockbox init` and so on.

## How it works

```
master password + random salt
        |  Argon2id (256 MiB, 3 passes, 4 lanes)
        v
   256-bit key
        |  AES-256-GCM (new random nonce on every save, header as associated data)
        v
   vault.json = header + nonce + ciphertext
```

| Decision | Reason |
| --- | --- |
| Argon2id | Each guess needs 256 MiB of memory, which makes guessing on GPUs expensive. |
| AES-GCM | It encrypts and detects changes in one step. |
| Header as associated data | The salt and Argon2 settings are readable but cannot be changed unnoticed. |
| Limits on settings read from the file | A malicious file cannot demand huge amounts of memory. |
| One error for wrong password and modified file | AES-GCM cannot tell them apart, so the app does not pretend to. |
| Write to a temporary file, then swap | A crash during a save does not leave a damaged vault. |
| File hash compared before each save | Two open copies do not normally overwrite each other's changes. |
| `secrets` for generation | It uses the operating system's secure random source. |

The breach check uses the [Have I Been Pwned](https://haveibeenpwned.com/API/v3#PwnedPasswords) range API. It sends the first 5 characters of the password's SHA-1 hash, receives every matching suffix, and compares them locally.

## Threat model

**Protected against**

- Someone who copies the vault file. They must guess the master password, at the full Argon2id cost per guess.
- Someone who edits the vault file. Opening it fails.
- Someone who walks up to the computer after the app has locked.

**Not protected against**

- Malware or a keylogger on the computer while the vault is unlocked.
- Secrets left in memory. Python cannot reliably erase strings, so they can remain after locking.
- Clipboard history, such as Win+V on Windows, which can keep a copy after the clipboard is cleared.
- Someone replacing the file with an older copy of the same vault.
- A weak or forgotten master password. There is no recovery.
- Old copies of the file after the master password changes. They still open with the old one.

The file also reveals its approximate size, and so roughly how much is stored. The strength estimate is a heuristic and can overrate a password.

## Tests

```
python -m unittest discover -s tests -v
```

The tests cover encryption round trips, modification of each part of the file, hostile files, failed writes, conflicting writers, nonce freshness, the audit, the breach check and the command line. GitHub Actions is set up to run them on Windows and Linux.

## Code

| File | Contents |
| --- | --- |
| `lockbox/vault.py` | Key derivation, encryption and storage |
| `lockbox/passwords.py` | Generator, strength estimate, breach check and audit |
| `lockbox/gui.py` | Desktop app |
| `lockbox/cli.py` | Command line tool |
