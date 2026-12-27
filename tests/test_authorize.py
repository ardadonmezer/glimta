"""The second privileged program: `glimta/core/authorize.py`.

Same outside-in style as `test_helper.py` - argv and environment in, exit code
and the file on disk out - because that pair is the entire contract this
module has with anything that calls it.
"""

from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import types
from pathlib import Path

import pytest

from glimta.core import authorize

PKEXEC_UID_9999 = {"PKEXEC_UID": "9999"}


@pytest.fixture(autouse=True)
def fake_passwd(monkeypatch):
    """A tiny, fixed uid->name table, so tests never depend on who is actually
    running them."""

    table = {9999: "alex", 42: "root"}

    class Entry:
        def __init__(self, name):
            self.pw_name = name

    def fake_getpwuid(uid):
        if uid not in table:
            raise KeyError(uid)
        return Entry(table[uid])

    if authorize.pwd is None:
        # No pwd module (Windows; see the import in glimta/core/authorize.py):
        # the table stands in for the whole module there.
        monkeypatch.setattr(authorize, "pwd", types.SimpleNamespace(getpwuid=fake_getpwuid))
    else:
        monkeypatch.setattr(authorize.pwd, "getpwuid", fake_getpwuid)
    return table


# --- the calling convention: grant or revoke, nothing else ------------------


@pytest.mark.parametrize(
    "args", [[], ["alex"], ["grant", "alex"], ["GRANT"], ["status"], ["a", "b"]]
)
def test_only_grant_or_revoke_is_accepted(args, tmp_path):
    """No usage text, no username on argv: the argument IS the calling
    convention, and a username here would let one account's admin password
    authorise a different one."""
    path = tmp_path / "45-glimta-scan.rules"
    code = authorize.main(args, environ=PKEXEC_UID_9999)
    assert code == authorize.EXIT_BAD_ARGS
    assert not path.exists()


# --- PKEXEC_UID: the only source of the username, and never argv or getuid --


def test_missing_pkexec_uid_fails_and_writes_nothing(tmp_path, monkeypatch):
    """The absent case the plan calls out by name: no fallback to `getuid()`,
    which inside a process already running as root is 0 and would silently
    write a rule for root."""
    path = tmp_path / "45-glimta-scan.rules"
    monkeypatch.setattr(authorize, "RULES_PATH", str(path))
    code = authorize.main(["grant"], environ={})
    assert code == authorize.EXIT_NO_PKEXEC_UID
    assert not path.exists()


def test_unparseable_pkexec_uid_fails_and_writes_nothing(tmp_path, monkeypatch):
    path = tmp_path / "45-glimta-scan.rules"
    monkeypatch.setattr(authorize, "RULES_PATH", str(path))
    code = authorize.main(["grant"], environ={"PKEXEC_UID": "not-a-number"})
    assert code == authorize.EXIT_NO_PKEXEC_UID
    assert not path.exists()


def test_pkexec_uid_with_no_passwd_entry_fails_and_writes_nothing(tmp_path, monkeypatch):
    path = tmp_path / "45-glimta-scan.rules"
    monkeypatch.setattr(authorize, "RULES_PATH", str(path))
    code = authorize.main(["grant"], environ={"PKEXEC_UID": "404"})
    assert code == authorize.EXIT_UNKNOWN_UID
    assert not path.exists()


def test_caller_username_resolves_through_pwd(monkeypatch):
    """PKEXEC_UID 9999 maps to "alex" only through the fake `pwd` table above -
    if this read `os.getuid()` instead it would resolve to whoever runs pytest."""
    assert authorize.caller_username(PKEXEC_UID_9999) == "alex"


# --- grant: writes the rule, atomically -------------------------------------


def _rules_path(tmp_path):
    return tmp_path / "45-glimta-scan.rules"


def _written_user(path) -> str | None:
    """The username a rule FILE names, read directly - this is only ever
    correct for a caller that can already read the file (root, or a test's
    own tmp_path). It is deliberately NOT production code: an unprivileged
    process cannot read the real RULES_PATH at all (see authorize.py's
    module docstring), which is exactly the bug is_authorised() below was
    rewritten to stop having."""
    text = Path(path).read_text(encoding="utf-8")
    match = re.search(r'subject\.user == (".*?")\s*\)', text)
    return None if match is None else json.loads(match.group(1))


def test_grant_writes_a_rule_naming_the_pkexec_caller(tmp_path, monkeypatch):
    path = _rules_path(tmp_path)
    monkeypatch.setattr(authorize, "RULES_PATH", str(path))
    code = authorize.main(["grant"], environ=PKEXEC_UID_9999)
    assert code == authorize.EXIT_OK
    assert _written_user(path) == "alex"


def test_grant_leaves_no_temp_file_behind(tmp_path, monkeypatch):
    path = _rules_path(tmp_path)
    monkeypatch.setattr(authorize, "RULES_PATH", str(path))
    authorize.main(["grant"], environ=PKEXEC_UID_9999)
    assert sorted(p.name for p in tmp_path.iterdir()) == [path.name]


def test_grant_is_world_readable(tmp_path, monkeypatch):
    """No privilege is needed to answer 'is a grant active' - the web panel
    and `glimta-scan-authorize status` both read this file unprivileged."""
    path = _rules_path(tmp_path)
    monkeypatch.setattr(authorize, "RULES_PATH", str(path))
    authorize.main(["grant"], environ=PKEXEC_UID_9999)
    assert stat.S_IMODE(path.stat().st_mode) & 0o044 == 0o044


def test_a_second_grant_overwrites_rather_than_merges(tmp_path, monkeypatch):
    """One username, not a list - see the module docstring. A machine with two
    accounts granting in turn ends with the most recent one authorised, not
    both."""
    path = _rules_path(tmp_path)
    monkeypatch.setattr(authorize, "RULES_PATH", str(path))
    authorize.main(["grant"], environ={"PKEXEC_UID": "42"})
    assert _written_user(path) == "root"
    authorize.main(["grant"], environ=PKEXEC_UID_9999)
    assert _written_user(path) == "alex"


# --- revoke: deletes the rule, unconditionally and idempotently ------------


def test_revoke_deletes_the_rule(tmp_path, monkeypatch):
    path = _rules_path(tmp_path)
    monkeypatch.setattr(authorize, "RULES_PATH", str(path))
    authorize.main(["grant"], environ=PKEXEC_UID_9999)
    assert path.exists()
    code = authorize.main(["revoke"], environ=PKEXEC_UID_9999)
    assert code == authorize.EXIT_OK
    assert not path.exists()


def test_revoke_with_no_rule_present_is_not_an_error(tmp_path, monkeypatch):
    path = _rules_path(tmp_path)
    monkeypatch.setattr(authorize, "RULES_PATH", str(path))
    assert authorize.main(["revoke"], environ=PKEXEC_UID_9999) == authorize.EXIT_OK


def test_revoke_still_requires_a_resolvable_pkexec_uid(tmp_path, monkeypatch):
    """Even though the username plays no part in WHAT gets deleted, an absent
    or unparseable PKEXEC_UID must still fail rather than silently proceed -
    the same closed rule as grant."""
    path = _rules_path(tmp_path)
    monkeypatch.setattr(authorize, "RULES_PATH", str(path))
    authorize.main(["grant"], environ=PKEXEC_UID_9999)
    code = authorize.main(["revoke"], environ={})
    assert code == authorize.EXIT_NO_PKEXEC_UID
    assert path.exists()  # untouched


def test_rendered_rule_names_the_granted_action(tmp_path):
    text = authorize.render_rule("alex")
    assert authorize.GRANTED_ACTION_ID in text
    assert '"alex"' in text


# --- is_authorised(): asks polkit, not the file -----------------------------
#
# /etc/polkit-1/rules.d/ is root:polkitd, 0750 on real hardware (Ubuntu 26) -
# an unprivileged process cannot read anything
# inside it no matter what the FILE's own mode is. is_authorised() asks
# `pkcheck` instead; these tests stub the subprocess call rather than
# actually invoking pkcheck (which is not installed the same way in a venv
# either, and would only tell us about THIS machine's live polkit state).


class _FakePkcheck:
    """Records the argv it was called with and answers with a canned
    (exit_code, stdout) pair, or raises whatever `raises` is set to."""

    def __init__(self, code=0, out="", raises=None):
        self.code = code
        self.out = out
        self.raises = raises
        self.calls: list[list[str]] = []

    def __call__(self, argv):
        self.calls.append(list(argv))
        if self.raises is not None:
            raise self.raises
        return self.code, self.out, ""


@pytest.mark.linux_only(reason="polkit: is_authorised asks pkcheck about this process by its /proc start time")
def test_a_permanent_rule_is_reported_as_granted():
    """The clean case, measured on Ubuntu 26 with the rule in place: exit 0,
    output is exactly `polkit.result=yes` and nothing else."""
    runner = _FakePkcheck(code=0, out="polkit\\56result=yes\n")
    assert authorize.is_authorised(runner) is True


@pytest.mark.linux_only(reason="polkit: is_authorised asks pkcheck about this process by its /proc start time")
def test_a_live_temporary_authorisation_is_not_reported_as_a_permanent_grant():
    """THE regression this exists to catch. Measured on Ubuntu 26 seconds
    after `revoke`, with rules.d empty: pkcheck still exited 0 because the
    auth_admin_keep window from the password just typed was live, but the
    output carried `polkit.temporary_authorization_id` alongside
    `polkit.result=yes`. That authorisation expires on its own within
    minutes - reporting it as a permanent grant would be exactly the same
    shape of lie the file-read version told, in new clothes. exit 0 is NOT
    sufficient on its own; this is the test that would fail if someone
    "simplified" the predicate back to `code == 0`."""
    runner = _FakePkcheck(
        code=0,
        out="polkit\\56result=yes\npolkit\\56temporary_authorization_id=tmpauthz10\n",
    )
    assert authorize.is_authorised(runner) is False


@pytest.mark.linux_only(reason="polkit: is_authorised asks pkcheck about this process by its /proc start time")
def test_no_rule_and_no_cache_is_reported_as_not_granted():
    """Measured on Ubuntu 26 immediately after `revoke`: exit 2 (no
    interaction was allowed), result names the implicit authorisation the
    action's own .policy defaults to."""
    runner = _FakePkcheck(
        code=2,
        out="polkit\\56result=auth_admin_keep\npolkit\\56retains_authorization_after_challenge=1\n",
    )
    assert authorize.is_authorised(runner) is False


@pytest.mark.linux_only(reason="polkit: is_authorised asks pkcheck about this process by its /proc start time")
def test_an_explicit_no_is_reported_as_not_granted():
    runner = _FakePkcheck(code=1, out="polkit\\56result=no\n")
    assert authorize.is_authorised(runner) is False


@pytest.mark.linux_only(reason="polkit: is_authorised asks pkcheck about this process by its /proc start time")
def test_a_dismissed_dialog_is_reported_as_not_granted():
    """exit 3 should never actually happen here - it means a dialog was
    dismissed, and this module never passes --allow-user-interaction - but
    handling it the same as any other non-yes result is more honest than
    treating an unlisted code as "cannot tell"."""
    runner = _FakePkcheck(code=3, out="polkit\\56result=no\n")
    assert authorize.is_authorised(runner) is False


def test_missing_pkcheck_binary_cannot_be_determined():
    runner = _FakePkcheck(raises=FileNotFoundError())
    assert authorize.is_authorised(runner) is None


@pytest.mark.parametrize("code", [126, 127])
def test_pkcheck_itself_failing_cannot_be_determined(code):
    """126: this call's own arguments were malformed (our bug). 127: pkcheck
    could not check at all (e.g. no D-Bus). Neither is "not granted" -
    Glimta cannot tell, and must say so rather than guess."""
    runner = _FakePkcheck(code=code, out="")
    assert authorize.is_authorised(runner) is None


def test_an_unreadable_proc_cannot_be_determined(monkeypatch):
    def boom():
        raise OSError("no /proc here")

    monkeypatch.setattr(authorize, "_own_process_triple", boom)
    runner = _FakePkcheck(code=0, out="polkit\\56result=yes\n")
    assert authorize.is_authorised(runner) is None
    assert runner.calls == []  # never reached pkcheck at all


@pytest.mark.linux_only(reason="polkit: is_authorised asks pkcheck about this process by its /proc start time")
def test_is_authorised_checks_the_scan_action_with_the_full_process_triple():
    """The man page is explicit: bare pid or pid,starttime are both racy for
    new code, which must always pass pid,pid-start-time,uid."""
    runner = _FakePkcheck(code=0, out="polkit\\56result=yes\n")
    authorize.is_authorised(runner)
    [argv] = runner.calls
    assert argv[:3] == ["pkcheck", "--action-id", authorize.GRANTED_ACTION_ID]
    triple = argv[argv.index("--process") + 1]
    pid, starttime, uid = triple.split(",")
    assert pid == str(os.getpid())
    assert uid == str(os.getuid())
    assert starttime.isdigit()


# --- the /proc/[pid]/stat parsing pkcheck's --process triple needs ----------


def test_starttime_is_field_22_past_the_parenthesised_comm():
    # A synthetic but shaped-like-the-real-thing line. fields[0] is field 3
    # (state); field 22 (starttime) is 22-3=19 slots later, so 19 dummy
    # fields (state + 18 more) precede it. comm deliberately contains a
    # space and a closing paren to prove the parse goes past the LAST ')'
    # rather than the first.
    fields_after_comm = ["S"] + ["0"] * 18 + ["987654321"] + ["0"] * 33
    line = "4242 (weird ) name) " + " ".join(fields_after_comm)
    assert authorize._parse_starttime(line) == "987654321"


# --- unescaping pkcheck's KEY=VALUE output -----------------------------------


def test_the_measured_dot_escape_round_trips():
    """Exactly what was seen on real hardware: a dot in the key comes back as
    an UNPADDED octal code, not a literal '.'."""
    fields = authorize._parse_pkcheck_fields("polkit\\56result=yes\n")
    assert fields == {"polkit.result": "yes"}


def test_multiple_fields_and_the_manuals_own_multibyte_example():
    """The man page's own RETURN VALUE example - f\\303\\270l,你好 - decoded as
    one UTF-8 string, not three mangled Latin-1 characters from decoding each
    escaped byte alone."""
    output = (
        "polkit\\56result=yes\n"
        "detail\\56note=f\\303\\270l\\54\\344\\275\\240\\345\\245\\275\n"
    )
    fields = authorize._parse_pkcheck_fields(output)
    assert fields["polkit.result"] == "yes"
    assert fields["detail.note"] == "føl,你好"


def test_a_raw_equals_inside_a_value_is_not_mistaken_for_the_delimiter():
    """pkcheck escapes '=' inside the content it did not insert itself, so a
    line's one raw '=' is always its own delimiter - this pins that down for
    a value that would otherwise look like a second key=value pair."""
    fields = authorize._parse_pkcheck_fields("detail\\56expr=a\\75b\n")
    assert fields == {"detail.expr": "a=b"}


# --- the policy file and the code have to agree -----------------------------


POLICY = (
    Path(__file__).resolve().parents[1]
    / "packaging" / "polkit" / "net.glimta.authorize.policy"
)


@pytest.fixture(scope="module")
def policy():
    import xml.etree.ElementTree as ET

    return ET.parse(POLICY).getroot()


def test_the_policy_authorises_exactly_one_action(policy):
    actions = policy.findall("action")
    assert [a.get("id") for a in actions] == ["net.glimta.authorize"]


def test_the_policy_points_at_the_authorize_helper_path(policy):
    annotated = {
        a.get("key"): a.text
        for a in policy.find("action").findall("annotate")
    }
    assert annotated["org.freedesktop.policykit.exec.path"] == authorize.HELPER_PATH


def test_the_authorize_action_never_keeps_the_answer(policy):
    """auth_admin without _keep, in all three defaults: this changes system
    authorisation and runs once, unlike net.glimta.scan's repeated-scan case."""
    defaults = policy.find("action").find("defaults")
    for name in ("allow_any", "allow_inactive", "allow_active"):
        assert defaults.find(name).text == "auth_admin"


def test_the_message_says_what_is_being_granted(policy):
    """Not the generic org.freedesktop.policykit.exec fallback text - the user
    should read a sentence about Glimta scanning, at the moment they are
    deciding whether to grant it."""
    message = policy.find("action").find("message").text
    assert "scan" in message.lower()


def test_two_glimta_actions_do_not_collide(policy):
    scan_policy = POLICY.with_name("net.glimta.scan.policy")
    import xml.etree.ElementTree as ET

    scan_ids = {a.get("id") for a in ET.parse(scan_policy).getroot().findall("action")}
    authorize_ids = {a.get("id") for a in policy.findall("action")}
    assert not (scan_ids & authorize_ids)


# --- placement -----------------------------------------------------------


def test_the_rules_file_sorts_before_a_local_administrators_own():
    """Below 50: polkit's rules.d numbering convention reserves the low
    numbers for the vendor/package range and 50+ for local overrides - a
    number under 50 loses to one at or above it."""
    stem = Path(authorize.RULES_PATH).stem
    number = int(re.match(r"(\d+)-", stem).group(1))
    assert number < 50


def test_the_authorize_helper_is_installed_outside_any_virtualenv():
    assert authorize.HELPER_PATH.startswith("/usr/")
    assert "venv" not in authorize.HELPER_PATH


# --- timeouts ----------------------------------------------------------------


def test_a_pkcheck_that_does_not_answer_in_time_is_cannot_tell():
    """polkit hung: "cannot tell" (None), never a hang - is_authorised() runs
    on every capabilities read and inside every Hedy turn."""
    runner = _FakePkcheck(raises=subprocess.TimeoutExpired("pkcheck", authorize.PKCHECK_TIMEOUT_S))
    assert authorize.is_authorised(runner) is None


def test_a_pkexec_prompt_left_open_past_the_limit_is_a_failed_command():
    def runner(argv):
        raise subprocess.TimeoutExpired(argv, authorize.PKEXEC_TIMEOUT_S)

    with pytest.raises(authorize.AuthorizeCommandFailed) as info:
        authorize.request_via_pkexec("grant", exists=lambda path: True, runner=runner)
    assert info.value.timed_out is True
    assert info.value.action == "grant"


@pytest.mark.linux_only(reason="polkit: is_authorised asks pkcheck about this process by its /proc start time")
def test_both_real_calls_carry_a_timeout(monkeypatch):
    """The default seam passes a timeout to subprocess.run: the long one for
    pkexec (a password prompt is in it), the short one for pkcheck."""
    seen = []

    def fake_run(argv, **kwargs):
        seen.append((argv[0], kwargs.get("timeout")))
        return subprocess.CompletedProcess(argv, 0, "polkit\\56result=yes\n", "")

    monkeypatch.setattr(authorize.subprocess, "run", fake_run)
    authorize.request_via_pkexec("grant", exists=lambda path: True)
    authorize.is_authorised()
    assert seen == [("pkexec", authorize.PKEXEC_TIMEOUT_S), ("pkcheck", authorize.PKCHECK_TIMEOUT_S)]
    assert authorize.PKEXEC_TIMEOUT_S > authorize.PKCHECK_TIMEOUT_S
