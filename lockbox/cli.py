"""Command line interface."""

from __future__ import annotations

import argparse
import getpass
import sys
from datetime import datetime
from pathlib import Path

from . import passwords, totp
from .vault import Entry, Vault, VaultError, default_path

CLEAR_AFTER_SECONDS = 20


def _ask_new_master() -> str:
    master = getpass.getpass("New master password: ")
    if getpass.getpass("Repeat it: ") != master:
        raise VaultError("The passwords do not match.")
    result = passwords.strength(master)
    if result.bits < passwords.WEAK_BELOW_BITS:
        raise VaultError(f"{result.label} master password. {' '.join(result.advice)}")
    return master


def _unlock(args) -> Vault:
    if not args.vault.exists():
        raise VaultError(f"No vault at {args.vault}. Create one with: lockbox init")
    return Vault.open(args.vault, getpass.getpass("Master password: "))


def _find_one(vault: Vault, text: str) -> Entry:
    found = vault.search(text)
    exact = [e for e in found if e.title.casefold() == text.casefold()]
    matches = exact or found
    if len(matches) == 1:
        return matches[0]
    if not matches:
        raise VaultError(f"Nothing matches '{text}'.")
    names = ", ".join(f"{e.title} ({e.username})" for e in matches)
    raise VaultError(f"'{text}' matches several entries: {names}")


def _copy_then_clear(text: str) -> None:
    """Hold text on the clipboard for a while, then clear it if it is still ours."""
    import tkinter

    root = tkinter.Tk()
    root.withdraw()
    root.clipboard_clear()
    root.clipboard_append(text)

    def clear():
        try:
            if root.clipboard_get() == text:
                root.clipboard_clear()
                root.clipboard_append("")
                root.update()
        except tkinter.TclError:
            pass  # the clipboard is empty or holds something that is not text
        root.destroy()

    print(f"Password copied. Clearing it in {CLEAR_AFTER_SECONDS} seconds...")
    root.after(CLEAR_AFTER_SECONDS * 1000, clear)
    try:
        root.mainloop()
    except KeyboardInterrupt:
        clear()


def cmd_init(args):
    if args.vault.exists():
        raise VaultError(f"A vault already exists at {args.vault}.")
    Vault.create(args.vault, _ask_new_master())
    print(f"Created {args.vault}\nThere is no way to recover a forgotten master password.")


def cmd_add(args):
    vault = _unlock(args)
    if args.generate:
        password = passwords.generate(args.length)
    else:
        password = getpass.getpass("Password to store: ")
    vault.add(Entry(args.title, args.username, password, args.url))
    print(f"Saved {args.title}. Password strength: {passwords.strength(password).label}.")


def cmd_list(args):
    for entry in _unlock(args).search(args.search):
        print(f"{entry.title:<24} {entry.username:<32} {entry.url}")


def cmd_get(args):
    entry = _find_one(_unlock(args), args.title)
    print(f"Title:    {entry.title}\nUsername: {entry.username}\nURL:      {entry.url}")
    print(f"Changed:  {datetime.fromtimestamp(entry.password_changed):%Y-%m-%d}")
    if args.show:
        print(f"Password: {entry.password}")
    else:
        _copy_then_clear(entry.password)


def cmd_code(args):
    vault = _unlock(args)
    entry = _find_one(vault, args.title)
    if args.set:
        key = getpass.getpass("Two-factor key from the website: ").strip()
        totp.parse(key)  # reject a bad key before storing it
        entry = vault.update(entry.id, totp=key)
    if not entry.totp:
        raise VaultError(f"{entry.title} has no two-factor key. Add one with: code --set")
    generator = totp.parse(entry.totp)
    print(f"{generator.code()}  (valid for {generator.seconds_left()} more seconds)")


def cmd_delete(args):
    vault = _unlock(args)
    entry = _find_one(vault, args.title)
    if input(f"Permanently delete {entry.title} ({entry.username})? [y/N] ").lower() == "y":
        vault.delete(entry.id)
        print("Deleted.")


def cmd_generate(args):
    print(passwords.generate(args.length, symbols=not args.no_symbols))


def cmd_check(args):
    password = getpass.getpass("Password to check: ")
    result = passwords.strength(password)
    print(f"{result.label} (about {result.bits:.0f} bits)")
    for line in result.advice:
        print(f"  - {line}")
    if args.breach and password:
        count = passwords.breach_count(password)
        print(f"Found {count:,} times in known breaches." if count else "Not found in known breaches.")


def cmd_audit(args):
    findings = passwords.audit(_unlock(args).entries)
    for finding in findings:
        print(f"{finding.entry.title:<24} {finding.problem}")
    print(f"{len(findings)} problem(s) found.")


def cmd_passwd(args):
    vault = _unlock(args)
    vault.change_master(_ask_new_master())
    print("Master password changed. Old copies of the file still open with the old one.")


def cmd_gui(args):
    from .gui import run

    run(args.vault)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="lockbox", description="A local, encrypted password manager")
    parser.add_argument("--vault", type=Path, default=default_path(), help="vault file to use")
    parser.set_defaults(run=cmd_gui)
    commands = parser.add_subparsers(dest="command", metavar="command")

    def command(name, function, help_text):
        sub = commands.add_parser(name, help=help_text)
        sub.set_defaults(run=function)
        return sub

    command("gui", cmd_gui, "open the desktop app (default)")
    command("init", cmd_init, "create a new vault")
    sub = command("add", cmd_add, "store a password")
    sub.add_argument("title")
    sub.add_argument("-u", "--username", default="")
    sub.add_argument("--url", default="")
    sub.add_argument("-g", "--generate", action="store_true", help="generate the password")
    sub.add_argument("-l", "--length", type=int, default=20)
    sub = command("list", cmd_list, "list entries, without passwords")
    sub.add_argument("search", nargs="?", default="")
    sub = command("get", cmd_get, "copy a password to the clipboard")
    sub.add_argument("title")
    sub.add_argument("--show", action="store_true", help="print it instead of copying it")
    sub = command("code", cmd_code, "show the current two-factor code")
    sub.add_argument("title")
    sub.add_argument("--set", action="store_true", help="store a two-factor key first")
    sub = command("delete", cmd_delete, "delete an entry")
    sub.add_argument("title")
    sub = command("generate", cmd_generate, "print a random password")
    sub.add_argument("-l", "--length", type=int, default=20)
    sub.add_argument("--no-symbols", action="store_true")
    sub = command("check", cmd_check, "rate a password without storing it")
    sub.add_argument("--breach", action="store_true", help="also ask Have I Been Pwned (online)")
    command("audit", cmd_audit, "find weak, reused and old passwords")
    command("passwd", cmd_passwd, "change the master password")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        args.run(args)
    except (VaultError, ValueError, OSError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    return 0
