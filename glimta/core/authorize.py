"""The privileged half of the permanent-grant flow: write or remove the polkit
`.rules` file that lets `net.glimta.scan` stop asking for a password.

This is the second (and last) piece of Glimta code that runs as root - see
`glimta/core/scanner/helper.py` for the first, and the design rule is the same:
boring, one call in, one exit code out, no sentences held.

**Why the username never comes from argv.** `main()` takes exactly one word,
`"grant"` or `"revoke"` - a closed vocabulary, like the scan helper's interface
name is checked rather than trusted. A username WOULD be an argument an
unprivileged caller controls, and this program runs as root because pkexec
just asked an administrator for a password on THEIR OWN account; if the name
came from argv, one user's admin password could authorise scanning for a
different account. So the username is read from `PKEXEC_UID`, which pkexec
itself sets to the uid of the process that invoked it - the same account whose
password was just typed - and resolved through `pwd`, never through
`os.getuid()`. `getuid()` inside a process already running as root is 0, so a
fallback to it would silently write a rule authorising root.

**Why an absent or unparseable PKEXEC_UID is a hard failure.** There is no
sensible default here - see above - so the only honest response is to write
nothing and fail loudly with a distinct exit code, rather than guess.

**Why it holds no sentences.** Same reason as the scan helper: this lives
under `glimta.core`, which `tests/test_layering.py` forbids from importing
`glimta.i18n`, `glimta.messages`, `glimta.web` and `glimta.cli`. Its whole
vocabulary is an exit code; the CLI and the web layer turn that into a
sentence on the unprivileged side.

**Why the rule names one username, not a list.** Glimta is a personal desktop
tool; a machine with several accounts each wanting a
permanent grant is not the scenario this exists for. `grant` overwrites
whichever username was previously authorised, and `revoke` removes the file
outright - there is no state to merge.

**Why `is_authorised()` asks polkit instead of reading the file it wrote.**
The first version stat'd `RULES_PATH` directly, on the assumption that a 0644
file is readable by anyone. Measured wrong on real hardware (Ubuntu 26):
`/etc/polkit-1/rules.d/` itself is `drwxr-x--- root:polkitd`, so an
unprivileged process cannot even stat anything inside it - the file's own mode
never gets consulted. `grant` and `status` disagreed with each other because
of exactly this. Asking `pkcheck` instead answers the question that actually
matters - "would a scan run right now without a prompt" - by asking polkit to
re-evaluate its own rules, which also means a local administrator's own
override (see the `RULES_PATH` comment: it sits below 50 so such a rule wins)
is reflected correctly instead of Glimta re-implementing rule precedence
badly.
"""

from __future__ import annotations

import functools
import json
import os

try:
    import pwd
except ImportError:
    # No pwd module on Windows. glimta-scan-authorize, the Linux scanner and
    # its permission flow (glimta/core/polkit_flow.py) import this module, so
    # a bare import would stop them from loading there; the polkit grant
    # itself is Linux-only and never reached on Windows. The name stays a
    # module attribute either way (tests/test_authorize.py patches it).
    pwd = None
import re
import subprocess
import sys

#: Exit codes. Numbered from 2 for the same reason as the scan helper's: 1 is
#: left free for whatever pkexec says when it refuses before this ever runs.
EXIT_OK = 0
EXIT_BAD_ARGS = 2
EXIT_NO_PKEXEC_UID = 3
EXIT_UNKNOWN_UID = 4

#: Below 50, so a local administrator's own rule still wins. Never shipped by a
#: package: it exists only once a user has granted it, at runtime, and each
#: packaging's removal script deletes it.
RULES_PATH = "/etc/polkit-1/rules.d/45-glimta-scan.rules"

#: The action this rule grants - written into the generated file as a JS
#: string literal by `render_rule`, and the same id `is_authorised()` below
#: asks polkit about directly (`pkcheck --action-id`).
GRANTED_ACTION_ID = "net.glimta.scan"

#: Where a system installation puts this module's own privileged shim. Named
#: the same way `RealScanner.HELPER_PATH` is: an absolute path, because polkit
#: needs one, and one pkexec will accept (root-owned, not writable by anyone
#: else) - which a virtualenv never is.
HELPER_PATH = "/usr/libexec/glimta-scan-authorize-helper"

#: The whole calling convention. No flags, no username: an argument to a
#: program running as root is not a place to add options.
ACTIONS = ("grant", "revoke")

#: How long `pkexec` may run: the password prompt is part of it, so the same
#: ceiling a scan through pkexec has (`scanner/real.py`, SCAN_TIMEOUT_S).
#: Without one, a prompt left open held a server thread - and the page's
#: Grant - for ever.
PKEXEC_TIMEOUT_S = 120.0
#: How long `pkcheck` may run: no prompt, one D-Bus question - the scanner's
#: COMMAND_TIMEOUT_S. It runs on every capabilities read and every Hedy turn.
PKCHECK_TIMEOUT_S = 15.0


class MissingPkexecUid(Exception):
    """`PKEXEC_UID` was not set, or was not an integer."""


class UnknownPkexecUid(Exception):
    """`PKEXEC_UID` named a uid with no matching passwd entry."""

    def __init__(self, uid: int) -> None:
        self.uid = uid
        super().__init__()


def caller_username(environ: dict[str, str] | None = None) -> str:
    """The unix user who invoked pkexec - never argv, never `os.getuid()`.

    `environ` is a seam for tests; production calls always read the real
    environment, which pkexec has already replaced with `PKEXEC_UID` set to the
    caller's uid.
    """
    env = os.environ if environ is None else environ
    raw = env.get("PKEXEC_UID")
    if raw is None:
        raise MissingPkexecUid()
    try:
        uid = int(raw)
    except ValueError:
        raise MissingPkexecUid() from None
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        raise UnknownPkexecUid(uid) from None


def render_rule(username: str) -> str:
    """The polkit JS rule text that grants `GRANTED_ACTION_ID` to `username`
    without asking again.

    `json.dumps` gives a correctly quoted and escaped JS string literal - the
    same tool used for the same reason wherever this codebase writes a string
    into a generated file (see `glimta/i18n.py`'s injection into the page).
    """
    literal = json.dumps(username)
    return (
        "// Written at runtime by `glimta-scan-authorize grant`, for one\n"
        "// account's own choice to stop being asked for a password on every\n"
        "// scan. Not shipped by any package - each packaging's removal\n"
        "// script deletes this file. Do not hand-edit: the next `grant`\n"
        "// overwrites it and `revoke` deletes it outright.\n"
        "polkit.addRule(function(action, subject) {\n"
        f'    if (action.id == "{GRANTED_ACTION_ID}" && subject.user == {literal}) {{\n'
        "        return polkit.Result.YES;\n"
        "    }\n"
        "});\n"
    )


def write_rule(username: str, path: str = RULES_PATH) -> None:
    """Write the rule atomically: a temp file in the same directory, then
    `os.replace()` onto the real name - the same pattern
    `glimta.core.recording.write_session_meta` uses, for the same reason. A
    reader (polkit, or our own status check) sees either the previous complete
    rule or the new one, never a half-written file.
    """
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(render_rule(username))
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


def remove_rule(path: str = RULES_PATH) -> None:
    """Delete the rule, tolerating its absence - `revoke` is idempotent."""
    try:
        os.remove(path)
    except FileNotFoundError:
        pass


def main(argv: list[str] | None = None, environ: dict[str, str] | None = None) -> int:
    """Grant or revoke the permanent scan authorisation for one account.

    Everything user-visible is the exit code: the CLI and the web layer read it
    and write the sentence, this module never does.
    """
    args = sys.argv[1:] if argv is None else list(argv)
    if len(args) != 1 or args[0] not in ACTIONS:
        return EXIT_BAD_ARGS
    action = args[0]

    try:
        username = caller_username(environ)
    except MissingPkexecUid:
        return EXIT_NO_PKEXEC_UID
    except UnknownPkexecUid:
        return EXIT_UNKNOWN_UID

    if action == "grant":
        write_rule(username, RULES_PATH)
    else:
        remove_rule(RULES_PATH)
    return EXIT_OK


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())


# --- the unprivileged side: asking polkit to run the program above ----------
#
# Everything below runs as an ordinary user - the CLI (glimta/cli_authorize.py)
# and the web layer both call it. It stays in this module rather than in
# glimta.cli or glimta.web for the same reason RealScanner's equivalent lives
# in glimta.core.scanner.real: the exit codes above are this module's own
# vocabulary, and the code that knows what they mean belongs next to them.
# What it must NOT do - and does not - is hold a sentence; see the module
# docstring.


def current_username() -> str:
    """The unix account this process itself runs as.

    For unprivileged callers only: `status` (was a grant made for ME?) and the
    web panel's decision whether to offer one. `main()` above never calls
    this - the account a grant or revoke acts on always comes from
    `PKEXEC_UID`, never from the caller's own identity.
    """
    return pwd.getpwuid(os.getuid()).pw_name


class AuthorizeCommandFailed(Exception):
    """`grant` or `revoke` did not succeed - pkexec refused, the helper is not
    installed, or the helper itself reported a problem. Carries the raw facts;
    the CLI and the web layer write the sentence.
    """

    def __init__(self, action: str, exit_code: int | None, detail: str | None,
                 timed_out: bool = False) -> None:
        self.action = action
        #: None means pkexec was never even invoked - the helper is missing -
        #: unless `timed_out`: pkexec ran, and was stopped at PKEXEC_TIMEOUT_S
        #: before it answered.
        self.exit_code = exit_code
        self.detail = detail
        self.timed_out = timed_out
        super().__init__()


def failure_reason(error: AuthorizeCommandFailed) -> tuple[str, dict[str, str]]:
    """The id of a failed `grant` or `revoke` and the plain values its
    sentence needs, for the unprivileged side that words it - this module
    holds no sentence. Reads the failure's fields and this module's
    constants, nothing else."""
    # A prompt left open past PKEXEC_TIMEOUT_S was not completed: "refused
    # or cancelled", the nearest there is.
    if error.timed_out:
        return "refused", {}
    if error.exit_code is None:
        return "helper_missing", {"path": HELPER_PATH}
    if error.exit_code in (126, 127):
        return "refused", {}
    if error.exit_code == EXIT_NO_PKEXEC_UID:
        return "no_pkexec_uid", {}
    if error.exit_code == EXIT_UNKNOWN_UID:
        return "unknown_uid", {}
    return "other", {"detail": error.detail or str(error.exit_code)}


def request_via_pkexec(
    action: str,
    helper_path: str = HELPER_PATH,
    exists=os.path.exists,
    runner=None,
) -> None:
    """Ask polkit to run the privileged helper. Raises on anything but success.

    The helper's presence is checked here rather than inferred from what
    pkexec says afterwards - the same reasoning as
    `RealScanner._scan_via_helper`: "not installed" and "not authorised" are
    different facts, worth telling apart before pkexec's own exit codes are
    even in play.
    """
    if action not in ACTIONS:
        raise ValueError(action)
    if not exists(helper_path):
        raise AuthorizeCommandFailed(action, None, None)
    run = runner or functools.partial(_run, timeout=PKEXEC_TIMEOUT_S)
    try:
        code, out, err = run(["pkexec", helper_path, action])
    except subprocess.TimeoutExpired:
        raise AuthorizeCommandFailed(action, None, None, timed_out=True) from None
    if code != EXIT_OK:
        raise AuthorizeCommandFailed(action, code, (err or out).strip() or None)


def _run(argv: list[str], timeout: float) -> tuple[int, str, str]:
    """The one subprocess seam this module uses, for both `pkexec` (above)
    and `pkcheck` (below) - the two external programs it ever shells out to.
    Raises subprocess.TimeoutExpired past `timeout` (the child is killed)."""
    proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    return proc.returncode, proc.stdout, proc.stderr


# --- is_authorised(): asking polkit, not the file ---------------------------


def _parse_starttime(stat_text: str) -> str:
    """Field 22 (`starttime`) of a `/proc/[pid]/stat` line - the one field
    `pkcheck --process pid,starttime,uid` needs alongside the pid and uid.

    Field 2 (`comm`, the executable's name) is parenthesised and may itself
    contain spaces or even ')' - a process named `sh (killed)` is legal - so
    this splits past the LAST ')' rather than tokenising the whole line by
    whitespace, which would shift every later field. `iw_parser.py` takes the
    same kind of care with untrusted delimited text for the same reason.
    """
    after_comm = stat_text[stat_text.rindex(")") + 2 :]
    fields = after_comm.split()
    return fields[19]  # field 22 overall: state(3) is fields[0], so 22-3=19


def _own_process_triple() -> str:
    """"pid,starttime,uid" for THIS process - the full form `man pkcheck`
    requires. Its own NOTES section is explicit: "Do not use either the bare
    pid or pid,start-time syntax forms for --process. There are race
    conditions in both. New code should always use pid,pid-start-time,uid."
    """
    pid = os.getpid()
    with open(f"/proc/{pid}/stat", encoding="utf-8") as f:
        starttime = _parse_starttime(f.read())
    return f"{pid},{starttime},{os.getuid()}"


#: pkcheck escapes every octet outside [a-zA-Z0-9_] - in both the key and the
#: value - as an UNPADDED octal code (`man pkcheck`, RETURN VALUE): a literal
#: dot comes back as `\56`, never `\056`. Measured, not assumed:
#: "polkit.result" prints as "polkit\56result".
_PKCHECK_OCTAL_ESCAPE = re.compile(rb"\\([0-7]{1,3})")


def _unescape_pkcheck_field(raw: str) -> str:
    """Undo the escaping above. Reassembled as bytes first and decoded once at
    the end - not decoded byte-by-byte - because a multi-byte UTF-8 sequence
    escapes as consecutive `\\NNN` codes (the manual's own example:
    f\\303\\270l\\54\\344\\275\\240\\345\\245\\275 is "føl,你好"), and decoding
    each byte alone would mangle it into three separate characters."""
    raw_bytes = _PKCHECK_OCTAL_ESCAPE.sub(
        lambda m: bytes([int(m.group(1), 8)]), raw.encode("ascii")
    )
    return raw_bytes.decode("utf-8", errors="replace")


def _parse_pkcheck_fields(output: str) -> dict[str, str]:
    """The `KEY=VALUE` lines `pkcheck` prints on stdout, unescaped.

    Splitting each line on the FIRST literal "=" is safe even though a value
    could itself contain one: pkcheck escapes "=" (it is outside
    [a-zA-Z0-9_]) inside the key and value text it did not insert itself, so
    the one raw "=" left on a line is always pkcheck's own delimiter.
    """
    fields: dict[str, str] = {}
    for line in output.splitlines():
        if "=" not in line:
            continue
        raw_key, _, raw_value = line.partition("=")
        fields[_unescape_pkcheck_field(raw_key)] = _unescape_pkcheck_field(raw_value)
    return fields


def is_authorised(runner=None) -> bool | None:
    """Would `net.glimta.scan` run right now, for THIS process, without a
    prompt? `True` / `False`, or `None` if polkit could not be asked at all
    (pkcheck missing, `/proc` unreadable, or an error pkcheck itself
    reports) - callers must show that as "cannot tell", never silently as
    "not granted": a confident wrong answer is the exact bug this replaced.

    **Why the exit code alone is not the answer.** `pkcheck` exits 0 in TWO
    different situations, and only one of them is a permanent grant. Measured
    on Ubuntu 26, installed .deb:

    - With the permanent rule in place: exit 0, output contains
      `polkit.result=yes` and nothing else.
    - With NO rule (just after `revoke`, `rules.d` empty), calling this again
      a few seconds later - polkit's own auth_admin_keep window, the same one
      that lets a *scan* skip re-prompting for a few minutes, was still live
      from the password just typed - ALSO exited 0, but with
      `polkit.temporary_authorization_id=tmpauthz10` in the output. That
      authorisation expires on its own within minutes. Reporting that as a
      permanent grant would tell the user a password typed once bought a
      standing exemption that then silently reverts - the same shape of lie
      `RULES_PATH`-reading used to tell, in a new costume.

    So the verdict is never `code == 0` alone: it is `result == "yes"` AND no
    `temporary_authorization_id` is present. NOT YET MEASURED: what the output
    looks like when a permanent rule exists AND a temporary authorisation
    happens to be live at the same time - this function assumes the
    conservative answer for that case (temporary_authorization_id present ->
    not permanently granted) until it is checked on hardware.
    """
    run = runner or functools.partial(_run, timeout=PKCHECK_TIMEOUT_S)
    try:
        triple = _own_process_triple()
    except OSError:
        return None
    try:
        code, out, _err = run(["pkcheck", "--action-id", GRANTED_ACTION_ID, "--process", triple])
    except (FileNotFoundError, subprocess.TimeoutExpired):
        # Not there, or polkit did not answer in time: cannot tell.
        return None
    if code not in (0, 1, 2, 3):
        # 126 (this call's own arguments were malformed - a bug here, not a
        # fact about the system) or 127 (pkcheck could not check at all, e.g.
        # no D-Bus). Either way: unknown, not "not granted".
        return None
    fields = _parse_pkcheck_fields(out)
    return fields.get("polkit.result") == "yes" and "polkit.temporary_authorization_id" not in fields
