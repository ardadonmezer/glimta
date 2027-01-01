"""The package repository: tools/repo/, the repo workflow, and what README.md
tells users about it.

The signing key is imported by tools/repo/import_key.sh, the script the
workflow runs, and its tests run it on keys made here, in a temporary
keyring, with gpg alone: every way the two signing secrets were seen to be
wrong is refused with a message that names it, and every passphrase that is
right is accepted, whatever characters it holds. The end-to-end test then
builds and verifies a whole repository with that keyring; it needs
apt-ftparchive, createrepo_c and rpm as well, and skips where one is
missing. Nothing here reads the developer's own keyring or agent: every gpg
runs with GNUPGHOME and HOME in a temporary directory and no terminal.

publish_r2.sh runs in the one mode that needs nothing: the upload plan of
--dry-run. The order of that plan is the point of the script, and it is
asserted on a small tree of empty files.

The workflow checks read the files as text, so they run wherever the suite
runs; the ones that need a YAML parser skip where PyYAML is not installed,
which it is not in the package builds. The summary the Windows test workflow
writes is run here as it stands in the file, on small reports.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import string
import subprocess
import sys
import tempfile
import textwrap
from collections.abc import Iterator
from pathlib import Path
from typing import NamedTuple
from xml.sax.saxutils import escape, quoteattr

import pytest

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools" / "repo"
SCRIPTS = ("import_key.sh", "build_repo.sh", "verify_repo.sh", "publish_r2.sh")
WORKFLOWS = ROOT / ".github" / "workflows"
REPO_YML = WORKFLOWS / "repo.yml"
RELEASE_YML = WORKFLOWS / "release.yml"
WINDOWS_YML = WORKFLOWS / "windows-tests.yml"
SOURCE = ROOT / "packaging" / "repo" / "repository.txt"
README = ROOT / "README.md"

#: The names the repository settings are entered under, by hand. Renaming one
#: here without renaming it there leaves the workflow skipping or failing.
SECRETS = ("REPO_SIGNING_SUBKEY", "REPO_SIGNING_PASSPHRASE", "R2_ACCESS_KEY_ID", "R2_SECRET_ACCESS_KEY")
VARIABLES = ("REPO_URL", "REPO_KEY_FPR", "R2_ACCOUNT_ID", "R2_BUCKET", "RELEASES_REPO")

def _source() -> dict[str, str]:
    values = {}
    for line in SOURCE.read_text(encoding="utf-8").splitlines():
        if line and not line.startswith("#"):
            key, _, value = line.partition("=")
            values[key] = value
    return values


# --- the scripts ---------------------------------------------------------------


@pytest.mark.parametrize("name", SCRIPTS)
def test_a_script_stops_at_the_first_error_and_does_not_trace(name):
    text = (TOOLS / name).read_text(encoding="utf-8")
    assert text.startswith("#!/usr/bin/env bash\n")
    assert re.search(r"^set -euo pipefail$", text, re.M)
    # tracing would print every expanded line, secrets included
    assert not re.search(r"^\s*set\s+(-\w*x|-o\s+xtrace)", text, re.M)
    assert "bash -x" not in text


@pytest.mark.linux_only(reason="bash: the repository scripts are shell scripts that run on a Linux runner")
@pytest.mark.parametrize("name", SCRIPTS)
def test_a_script_is_executable_and_parses(name):
    path = TOOLS / name
    assert path.stat().st_mode & 0o111
    result = subprocess.run(["bash", "-n", str(path)], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


def test_the_apt_side_names_i386_by_default():
    """An amd64 machine that also has i386 enabled asks every repository for
    an i386 index, and apt prints a notice at each update about one without
    it. The packages are in the index of "all"; the others are empty."""
    text = (TOOLS / "build_repo.sh").read_text(encoding="utf-8")
    assert re.findall(r"^APT_ARCHES=\$\{APT_ARCHES:-(.*)\}$", text, re.M) == ["all amd64 arm64 i386"]
    assert re.findall(r"^#   APT_ARCHES .*\(default: (.*)\)$", text, re.M) == ["all amd64 arm64 i386"]
    assert "APT_ARCHES" not in REPO_YML.read_text(encoding="utf-8")


#: A tree as build_repo.sh lays it out; the contents do not matter here.
TREE = (
    "apt/pool/main/g/glimta/glimta_1.0.0_all.deb",
    "apt/pool/main/g/glimta/glimta_1.0.1_all.deb",
    "apt/dists/stable/InRelease",
    "apt/dists/stable/Release",
    "apt/dists/stable/Release.gpg",
    "apt/dists/stable/main/binary-all/Packages",
    "apt/dists/stable/main/binary-all/Packages.gz",
    "apt/glimta.asc",
    "rpm/packages/glimta-1.0.1-1.fc44.noarch.rpm",
    "rpm/repodata/aaaa-primary.xml.gz",
    "rpm/repodata/repomd.xml",
    "rpm/repodata/repomd.xml.asc",
    "rpm/RPM-GPG-KEY-glimta",
    "rpm/glimta.repo",
)


def _md5(data: bytes) -> str:
    return hashlib.md5(data, usedforsecurity=False).hexdigest()


def _make_tree(tmp_path: Path) -> Path:
    tree = tmp_path / "site"
    for path in TREE:
        (tree / path).parent.mkdir(parents=True, exist_ok=True)
        (tree / path).write_bytes(f"new {path}\n".encode())
    return tree


def _dry_run(tree: Path, remote: dict[str, bytes], tmp_path: Path) -> subprocess.CompletedProcess:
    listing = tmp_path / "remote.txt"
    listing.write_text("".join(f"{_md5(data)}  {key}\n" for key, data in remote.items()), encoding="utf-8",
                       newline="\n")
    return subprocess.run(["bash", str(TOOLS / "publish_r2.sh"), "--dry-run", "--remote-list", str(listing), str(tree)],
                          capture_output=True, text=True)


def _group(key: str) -> int:
    """The step of the upload order a key belongs to (publish_r2.sh's header)."""
    if key.startswith(("apt/pool/", "rpm/packages/")):
        return 1
    if key.endswith("/InRelease") or key in ("rpm/repodata/repomd.xml", "rpm/repodata/repomd.xml.asc"):
        return 3
    if key.startswith(("apt/dists/", "rpm/repodata/")):
        return 2
    return 4


@pytest.mark.linux_only(reason="bash: the repository scripts are shell scripts that run on a Linux runner")
def test_the_upload_runs_packages_then_indices_then_entry_points_then_deletes(tmp_path):
    tree = _make_tree(tmp_path)
    remote = {
        # unchanged: not uploaded again
        "apt/glimta.asc": b"new apt/glimta.asc\n",
        "apt/pool/main/g/glimta/glimta_1.0.0_all.deb": b"new apt/pool/main/g/glimta/glimta_1.0.0_all.deb\n",
        # changed: uploaded
        "rpm/RPM-GPG-KEY-glimta": b"an older key\n",
        # gone from the tree: deleted
        "rpm/repodata/old-primary.xml.gz": b"old\n",
        "apt/pool/main/g/glimta/glimta_0.9.0_all.deb": b"old\n",
        # outside apt/ and rpm/: not the script's to delete
        "index.html": b"<p>hello</p>\n",
    }
    result = _dry_run(tree, remote, tmp_path)
    assert result.returncode == 0, result.stderr
    ops = [tuple(line.split(" ", 1)) for line in result.stdout.splitlines()]
    puts = [key for op, key in ops if op == "PUT"]
    deletes = [key for op, key in ops if op == "DELETE"]
    assert {op for op, _ in ops} <= {"PUT", "DELETE"}

    assert sorted(puts) == sorted(set(TREE) - {"apt/glimta.asc", "apt/pool/main/g/glimta/glimta_1.0.0_all.deb"})
    assert sorted(deletes) == ["apt/pool/main/g/glimta/glimta_0.9.0_all.deb", "rpm/repodata/old-primary.xml.gz"]
    # every PUT before the first DELETE
    assert [op for op, _ in ops] == ["PUT"] * len(puts) + ["DELETE"] * len(deletes)
    # packages < indices < entry points < key files and glimta.repo
    groups = [_group(key) for key in puts]
    assert groups == sorted(groups) and set(groups) == {1, 2, 3, 4}
    entry = [key for key in puts if _group(key) == 3]
    assert entry == ["apt/dists/stable/InRelease", "rpm/repodata/repomd.xml", "rpm/repodata/repomd.xml.asc"]
    assert "rpm/RPM-GPG-KEY-glimta" in puts and "apt/glimta.asc" not in puts


@pytest.mark.linux_only(reason="bash: the repository scripts are shell scripts that run on a Linux runner")
def test_an_unchanged_tree_plans_nothing(tmp_path):
    tree = _make_tree(tmp_path)
    result = _dry_run(tree, {path: f"new {path}\n".encode() for path in TREE}, tmp_path)
    assert result.returncode == 0, result.stderr
    assert result.stdout == ""


@pytest.mark.linux_only(reason="bash: the repository scripts are shell scripts that run on a Linux runner")
def test_a_file_the_order_does_not_know_stops_the_plan(tmp_path):
    tree = _make_tree(tmp_path)
    (tree / "apt" / "notes.txt").write_text("?\n", encoding="utf-8", newline="\n")
    result = _dry_run(tree, {}, tmp_path)
    assert result.returncode == 1
    assert "apt/notes.txt" in result.stderr and result.stdout == ""


# --- importing the signing subkey ----------------------------------------------

IMPORT_KEY = TOOLS / "import_key.sh"
#: The tools every key test needs; without one of them the test skips.
GPG_TOOLS = ("gpg", "gpg-agent", "gpgconf", "gpg-connect-agent")
#: The passphrase of the keys made for the tests that are not about it.
PASSPHRASE = "correct horse battery staple"

NOT_A_BLOCK = ("REPO_SIGNING_SUBKEY is not an armored OpenPGP secret key block; "
               "paste the whole output of the export command, from BEGIN to END")
DOES_NOT_UNLOCK = ("the signing subkey could not be used: REPO_SIGNING_PASSPHRASE does not "
                   "unlock it (check for a wrong value or stray whitespace)")
HOLDS_THE_PRIMARY = ("REPO_SIGNING_SUBKEY holds the primary secret key; export the signing "
                     "subkey only (gpg --armor --export-secret-subkeys SUBKEY_FPR!)")

#: Passphrases that must work as they are typed: each one protects its own
#: key, and the import must unlock it. The letters are written as escapes so
#: this file stays ASCII.
PASSPHRASE_VARIANTS = {
    "spaces": "a passphrase with  two spaces inside",
    "single-quote": "it's the passphrase",
    "double-quote": 'say "yes" to it',
    "dollar": "costs $5, or $HOME, or $(id)",
    "backslash": "back\\slash \\n and \\\\",
    "percent": "100% sure, %41 %s %%",
    "non-ascii": "letters çğıöşü and ÇĞİÖŞÜ",
    "long-120": ((string.ascii_letters + string.digits) * 2)[:120],
}


class MadeKey(NamedTuple):
    fingerprint: str  # of the primary key
    subkey: str  # armored export of the signing subkey only, as the secret holds it
    whole: str  # armored export of the primary secret key and the subkey
    public: str  # armored export of the public key


def _gpg_env(gnupghome: Path, **extra: str) -> dict[str, str]:
    """An environment of its own for every gpg the tests start: the keyring
    and the home directory are temporary, there is no GPG_TTY, and it is not
    a GitHub runner unless ``extra`` says so."""
    env = {"PATH": os.environ.get("PATH", os.defpath), "HOME": str(gnupghome.parent),
           "GNUPGHOME": str(gnupghome), "LC_ALL": "C.UTF-8"}
    env.update(extra)
    return env


def _run(args: list[str], env: dict[str, str], stdin: bytes | None = None) -> subprocess.CompletedProcess:
    """Run without a terminal: a new session has no controlling one, and
    stdin is the given bytes or nothing."""
    return subprocess.run(args, env=env, input=stdin if stdin is not None else b"",
                          capture_output=True, start_new_session=True, timeout=120, check=False)


def _checked(args: list[str], env: dict[str, str], stdin: bytes | None = None) -> bytes:
    result = _run(args, env, stdin)
    assert result.returncode == 0, (args[:4], result.stderr.decode(errors="replace"))
    return result.stdout


def _needs_gpg() -> None:
    missing = [tool for tool in GPG_TOOLS if shutil.which(tool) is None]
    if missing:
        pytest.skip(f"{', '.join(missing)} not installed")


def _stop_agent(home: Path) -> None:
    if home.exists():
        _run(["gpgconf", "--kill", "all"], _gpg_env(home))


#: The longest directory the keyrings may sit in: a socket path is limited to
#: 107 bytes, and gpg-agent's longest socket name adds about 35 to it.
SHORT_ENOUGH = 60


def _short_dir(tmp_path_factory, name: str) -> tuple[Path, bool]:
    """A new directory for keyrings: under pytest's own temporary directory
    when its path is short enough, else a new one in /tmp (True: remove it
    afterwards). A package build may run the suite under a long TMPDIR."""
    base = tmp_path_factory.mktemp(name)
    if len(str(base)) <= SHORT_ENOUGH:
        return base, False
    return Path(tempfile.mkdtemp(prefix=f"glimta-{name}-", dir="/tmp")), True


@pytest.fixture
def keyrings(tmp_path_factory):
    """A function that hands out new GNUPGHOME paths. They are short
    (_short_dir): where there is no /run/user directory (a container),
    gpg-agent puts its sockets inside GNUPGHOME. Every
    agent started in one is stopped at the end, with that keyring's own
    environment, never the developer's."""
    _needs_gpg()
    base, remove = _short_dir(tmp_path_factory, "g")
    made: list[Path] = []

    def new() -> Path:
        home = base / f"k{len(made)}"
        made.append(home)
        return home

    yield new
    for home in made:
        _stop_agent(home)
    if remove:
        shutil.rmtree(base, ignore_errors=True)


def _make_key(home: Path, passphrase: str) -> MadeKey:
    """An Ed25519 primary key that only certifies, with an Ed25519 signing
    subkey, both protected by ``passphrase``: the shape of the repository
    key. The passphrase goes to gpg on stdin, never as an argument."""
    home.mkdir(mode=0o700)  # gpg-agent does not start in a GNUPGHOME that is not there yet
    env = _gpg_env(home)
    secret = (passphrase + "\n").encode("utf-8")
    loop = ["--pinentry-mode", "loopback", "--passphrase-fd", "0"]
    _checked(["gpg", "--batch", *loop, "--quick-gen-key", "Repository Test <repo-test@example.org>",
              "ed25519", "cert", "never"], env, secret)
    listing = _checked(["gpg", "--batch", "--with-colons", "--list-keys"], env).decode()
    fingerprint = re.search(r"^pub:.*\nfpr:(?:[^:]*:){8}([0-9A-F]{40}):", listing, re.MULTILINE)[1]
    _checked(["gpg", "--batch", *loop, "--quick-add-key", fingerprint, "ed25519", "sign", "never"], env, secret)
    listing = _checked(["gpg", "--batch", "--with-colons", "--list-keys", fingerprint], env).decode()
    sub = re.search(r"^sub:.*\nfpr:(?:[^:]*:){8}([0-9A-F]{40}):", listing, re.MULTILINE)[1]

    def export(*args: str) -> str:
        return _checked(["gpg", "--batch", *loop, "--armor", *args], env, secret).decode()

    return MadeKey(fingerprint, export("--export-secret-subkeys", f"{sub}!"),
                   export("--export-secret-keys", fingerprint), export("--export", fingerprint))


@pytest.fixture(scope="module")
def key(tmp_path_factory) -> Iterator[MadeKey]:
    """The key of every test that is not about the passphrase: PASSPHRASE
    protects it. Made once; each test imports it into a keyring of its own."""
    _needs_gpg()
    base, remove = _short_dir(tmp_path_factory, "m")
    home = base / "k"
    yield _make_key(home, PASSPHRASE)
    _stop_agent(home)
    if remove:
        shutil.rmtree(base, ignore_errors=True)


def _import(home: Path, subkey: str, passphrase: str, fingerprint: str, **extra: str) -> subprocess.CompletedProcess:
    """import_key.sh as the workflow runs it: the secrets in the environment."""
    env = _gpg_env(home, REPO_SIGNING_SUBKEY=subkey, REPO_SIGNING_PASSPHRASE=passphrase,
                   REPO_KEY_FPR=fingerprint, **extra)
    result = _run([str(IMPORT_KEY)], env)
    return subprocess.CompletedProcess(result.args, result.returncode,
                                       result.stdout.decode("utf-8"), result.stderr.decode("utf-8"))


def _secret_lines(block: str) -> list[str]:
    """The base64 lines of an armored block: what must never be printed."""
    return [line for line in block.splitlines() if len(line) > 20 and not line.startswith("-----")]


def _assert_refused(result: subprocess.CompletedProcess, message: str, *secrets: str) -> None:
    """Refused with exactly one line, the given one, and no secret in it."""
    assert result.returncode == 1, result
    assert result.stderr == f"import_key: {message}\n", result.stderr
    assert result.stdout == "", result.stdout
    for secret in secrets:
        assert secret not in result.stdout + result.stderr


def _signs_like_build_repo(home: Path, fingerprint: str) -> None:
    """Sign as build_repo.sh signs (no pinentry option, no terminal) and
    verify: what the import promises the build."""
    env = _gpg_env(home)
    signature = _checked(["gpg", "--batch", "--yes", "--digest-algo", "SHA512", "-u", fingerprint,
                          "--armor", "--detach-sign"], env, b"the repository index\n")
    data = home.parent / "signed.txt"
    data.write_bytes(b"the repository index\n")
    sig = home.parent / "signed.txt.asc"
    sig.write_bytes(signature)
    _checked(["gpg", "--batch", "--verify", str(sig), str(data)], env)


@pytest.mark.linux_only(reason="bash: the repository scripts are shell scripts that run on a Linux runner")
def test_the_subkey_is_imported_unlocked_and_signs_without_asking(keyrings, key):
    home = keyrings()
    # the fingerprint as people write it: groups of four, any case
    grouped = " ".join(key.fingerprint[i:i + 4] for i in range(0, 40, 4)).lower()
    result = _import(home, key.subkey, PASSPHRASE, grouped)
    assert result.returncode == 0, result.stderr
    assert re.search(r"^sec#\s", result.stdout, re.MULTILINE)
    assert re.search(r"^ssb\s.*\[S\]", result.stdout, re.MULTILINE)
    assert result.stdout.endswith(f"import_key: the signing subkey of {key.fingerprint} is imported and unlocked\n")
    assert PASSPHRASE not in result.stdout + result.stderr
    assert (home / "gpg-agent.conf").read_text() == "allow-preset-passphrase\n"
    assert home.stat().st_mode & 0o777 == 0o700
    _signs_like_build_repo(home, key.fingerprint)


@pytest.mark.linux_only(reason="bash: the repository scripts are shell scripts that run on a Linux runner")
@pytest.mark.parametrize("passphrase", PASSPHRASE_VARIANTS.values(), ids=PASSPHRASE_VARIANTS.keys())
def test_every_right_passphrase_unlocks_the_subkey(keyrings, passphrase):
    key = _make_key(keyrings(), passphrase)
    home = keyrings()
    result = _import(home, key.subkey, passphrase, key.fingerprint)
    assert result.returncode == 0, result.stderr
    assert passphrase not in result.stdout + result.stderr
    _signs_like_build_repo(home, key.fingerprint)


def test_the_long_passphrase_is_120_characters():
    assert len(PASSPHRASE_VARIANTS["long-120"]) == 120


@pytest.mark.linux_only(reason="bash: the repository scripts are shell scripts that run on a Linux runner")
@pytest.mark.parametrize("given", ["a wrong passphrase", PASSPHRASE + " ", " " + PASSPHRASE, PASSPHRASE.upper()],
                         ids=["wrong", "trailing-space", "leading-space", "wrong-case"])
def test_a_passphrase_that_does_not_unlock_the_subkey_stops_the_import(keyrings, key, given):
    result = _import(keyrings(), key.subkey, given, key.fingerprint)
    _assert_refused(result, DOES_NOT_UNLOCK, given, PASSPHRASE, *_secret_lines(key.subkey))


@pytest.mark.linux_only(reason="bash: the repository scripts are shell scripts that run on a Linux runner")
@pytest.mark.parametrize("ending", ["\n", "\r\n"], ids=["lf", "crlf"])
def test_a_line_break_after_the_passphrase_is_ignored(keyrings, key, ending):
    """gpg-preset-passphrase drops a line break at the end of what it reads,
    so a secret saved with one still works; tools/repo/README.md says so."""
    home = keyrings()
    result = _import(home, key.subkey, PASSPHRASE + ending, key.fingerprint)
    assert result.returncode == 0, result.stderr
    _signs_like_build_repo(home, key.fingerprint)


def _not_a_block(key: MadeKey, kind: str) -> str:
    lines = key.subkey.splitlines()
    return {
        "plain-text": "the signing subkey of the repository",
        "fingerprint": key.fingerprint,
        "public-key-block": key.public,
        "first-half": "\n".join(lines[:len(lines) // 2]),
        "middle-missing": "\n".join(lines[:3] + lines[-3:]),
        "no-begin-line": "\n".join(lines[1:]),
    }[kind]


@pytest.mark.linux_only(reason="bash: the repository scripts are shell scripts that run on a Linux runner")
@pytest.mark.parametrize("kind", ["plain-text", "fingerprint", "public-key-block", "first-half", "middle-missing",
                                  "no-begin-line"])
def test_a_subkey_that_is_not_a_secret_key_block_is_named(keyrings, key, kind):
    result = _import(keyrings(), _not_a_block(key, kind), PASSPHRASE, key.fingerprint)
    _assert_refused(result, NOT_A_BLOCK, PASSPHRASE, *_secret_lines(key.subkey))


@pytest.mark.linux_only(reason="bash: the repository scripts are shell scripts that run on a Linux runner")
def test_an_export_with_the_primary_secret_key_is_refused(keyrings, key):
    result = _import(keyrings(), key.whole, PASSPHRASE, key.fingerprint)
    _assert_refused(result, HOLDS_THE_PRIMARY, PASSPHRASE, *_secret_lines(key.whole))


@pytest.mark.linux_only(reason="bash: the repository scripts are shell scripts that run on a Linux runner")
def test_a_subkey_of_another_key_is_refused(keyrings, key):
    other = "0123456789ABCDEF" * 2 + "01234567"
    result = _import(keyrings(), key.subkey, PASSPHRASE, other)
    _assert_refused(result, f"REPO_SIGNING_SUBKEY belongs to the key {key.fingerprint}, not to REPO_KEY_FPR "
                            f"{other}; export the signing subkey of the repository key",
                    PASSPHRASE, *_secret_lines(key.subkey))


@pytest.mark.linux_only(reason="bash: the repository scripts are shell scripts that run on a Linux runner")
@pytest.mark.parametrize("subkey, passphrase, fingerprint, message", [
    ("", PASSPHRASE, "A" * 40, "the REPO_SIGNING_SUBKEY secret is empty"),
    ("x", "", "A" * 40, "the REPO_SIGNING_PASSPHRASE secret is empty"),
    ("x", PASSPHRASE, "", "REPO_KEY_FPR is not a 40 digit fingerprint"),
    ("x", PASSPHRASE, "A" * 39, "REPO_KEY_FPR is not a 40 digit fingerprint"),
], ids=["empty-subkey", "empty-passphrase", "empty-fingerprint", "short-fingerprint"])
def test_an_empty_input_is_named(keyrings, subkey, passphrase, fingerprint, message):
    home = keyrings()
    _assert_refused(_import(home, subkey, passphrase, fingerprint), message)
    assert not home.exists()


@pytest.mark.linux_only(reason="bash: the repository scripts are shell scripts that run on a Linux runner")
def test_on_a_github_runner_the_refusal_is_an_error_annotation(keyrings, key):
    result = _import(keyrings(), key.subkey, "a wrong passphrase", key.fingerprint, GITHUB_ACTIONS="true")
    assert result.returncode == 1
    assert result.stdout == f"::error::{DOES_NOT_UNLOCK}\n"
    assert result.stderr == ""


@pytest.mark.linux_only(reason="bash: the repository scripts are shell scripts that run on a Linux runner")
def test_a_keyring_already_in_use_is_left_alone(keyrings, key):
    home = keyrings()
    home.mkdir(mode=0o700)
    (home / "pubring.kbx").write_bytes(b"already here")
    result = _import(home, key.subkey, PASSPHRASE, key.fingerprint)
    _assert_refused(result, "GNUPGHOME is not an empty directory; this script only fills a new keyring")
    assert sorted(p.name for p in home.iterdir()) == ["pubring.kbx"]
    assert (home / "pubring.kbx").read_bytes() == b"already here"


#: What the end-to-end test runs besides gpg: build_repo.sh and verify_repo.sh,
#: and the two tools that make its packages.
BUILD_TOOLS = ("apt-ftparchive", "createrepo_c", "rpm", "rpmsign", "rpmkeys", "rpmbuild", "dpkg-deb", "python3",
               "gzip", "sha256sum")

_SPEC = """Name: glimta-repo-test
Version: 1.0.0
Release: 1
Summary: An empty package for the repository test
License: Apache-2.0
BuildArch: noarch

%description
An empty package for the repository test.

%files
"""

_CONTROL = """Package: glimta-repo-test
Version: 1.0.0
Architecture: all
Maintainer: Repository Test <repo-test@example.org>
Description: An empty package for the repository test
"""


def _make_packages(tmp_path: Path, assets: Path) -> None:
    """One empty .deb and one empty .rpm, the shape of a release."""
    env = {"PATH": os.environ.get("PATH", os.defpath), "HOME": str(tmp_path), "LC_ALL": "C.UTF-8"}
    root = tmp_path / "deb-root"
    (root / "DEBIAN").mkdir(parents=True, mode=0o755)
    (root / "DEBIAN").chmod(0o755)
    (root / "DEBIAN" / "control").write_text(_CONTROL, encoding="utf-8")
    _checked(["dpkg-deb", "--root-owner-group", "--build", str(root),
              str(assets / "glimta-repo-test_1.0.0_all.deb")], env)
    top = tmp_path / "rpmbuild"
    spec = tmp_path / "glimta-repo-test.spec"
    spec.write_text(_SPEC, encoding="utf-8")
    _checked(["rpmbuild", "-bb", "--nodeps", "--define", f"_topdir {top}", "--define", f"_rpmdir {assets}",
              "--define", "_build_name_fmt %%{NAME}-%%{VERSION}-%%{RELEASE}.%%{ARCH}.rpm", str(spec)], env)


@pytest.mark.linux_only(reason="bash: the repository scripts are shell scripts that run on a Linux runner")
def test_a_repository_is_built_and_verified_with_a_passphrase_protected_subkey(keyrings, tmp_path):
    missing = [tool for tool in BUILD_TOOLS if shutil.which(tool) is None]
    if missing:
        pytest.skip(f"building a repository needs {', '.join(missing)}, not installed")
    passphrase = "build \"it\" with $ and % and \\ and çğıöşü"
    key = _make_key(keyrings(), passphrase)
    home = keyrings()
    result = _import(home, key.subkey, passphrase, key.fingerprint)
    assert result.returncode == 0, result.stderr
    assets = tmp_path / "assets" / "v1.0.0"
    assets.mkdir(parents=True)
    _make_packages(tmp_path, assets)
    site = tmp_path / "site"
    url = "https://repo.example.org"
    env = _gpg_env(home, REPO_KEY_FPR=key.fingerprint, REPO_URL=url)
    build = _run([str(TOOLS / "build_repo.sh"), "--assets", str(tmp_path / "assets"), "--out", str(site)], env)
    out = (build.stdout + build.stderr).decode("utf-8", errors="replace")
    assert build.returncode == 0, out
    assert f"apt 1 .deb, rpm 1 .rpm (1 signed now, 0 reused), key {key.fingerprint}" in out
    assert passphrase not in out
    dist = site / "apt" / "dists" / "stable"
    release = (dist / "Release").read_text(encoding="utf-8")
    assert re.findall(r"^Architectures: (.*)$", release, re.M) == ["all amd64 arm64 i386"]
    for arch in ("amd64", "arm64", "i386"):
        assert (dist / "main" / f"binary-{arch}" / "Packages").read_bytes() == b"", arch
        assert f" main/binary-{arch}/Packages\n" in release, arch
    assert b"Package: " in (dist / "main" / "binary-all" / "Packages").read_bytes()
    # verified by a keyring of its own, holding the public key from the tree
    verify = _run([str(TOOLS / "verify_repo.sh"), str(site), key.fingerprint], _gpg_env(tmp_path / "unused",
                                                                                         REPO_URL=url))
    report = verify.stdout.decode("utf-8", errors="replace")
    assert verify.returncode == 0, report + verify.stderr.decode(errors="replace")
    assert "FAIL" not in report
    assert report.endswith(f"verify_repo: all checks passed; key {key.fingerprint}; served from {url}\n")


@pytest.mark.parametrize("flag", ["--passphrase ", "--passphrase-file", "--passphrase=", "set -x"])
def test_the_import_never_puts_a_secret_on_a_command_line(flag):
    assert flag not in IMPORT_KEY.read_text(encoding="utf-8")


# --- the workflows -------------------------------------------------------------


def test_the_repo_workflow_runs_only_when_started():
    text = REPO_YML.read_text(encoding="utf-8")
    assert not re.search(r"^\s*schedule\s*:", text, re.M)
    assert "cron" not in text


def test_the_repo_workflow_uses_exactly_the_agreed_names():
    text = REPO_YML.read_text(encoding="utf-8")
    for name in SECRETS + VARIABLES:
        assert name in text, name
    assert set(re.findall(r"secrets\.(\w+)", text)) == set(SECRETS)
    assert set(re.findall(r"vars\.(\w+)", text)) == set(VARIABLES)


def test_release_passes_only_the_agreed_secrets():
    text = RELEASE_YML.read_text(encoding="utf-8")
    assert set(re.findall(r"secrets\.(\w+)", text)) <= set(SECRETS)
    assert "secrets: inherit" not in text


def test_release_keeps_its_jobs():
    text = RELEASE_YML.read_text(encoding="utf-8")
    jobs = re.findall(r"^  ([\w-]+):\n", text[text.index("\njobs:\n"):], re.M)
    assert jobs == ["deb", "rpm", "release", "repo"]


def test_the_workflows_are_valid_yaml():
    yaml = pytest.importorskip("yaml")
    for path in (REPO_YML, RELEASE_YML):
        assert isinstance(yaml.safe_load(path.read_text(encoding="utf-8")), dict), path.name


def test_the_repo_workflow_reads_and_nothing_more():
    yaml = pytest.importorskip("yaml")
    flow = yaml.safe_load(REPO_YML.read_text(encoding="utf-8"))
    # YAML 1.1 reads the key "on" as True
    assert set(flow[True]) == {"workflow_dispatch", "workflow_call"}
    assert flow["permissions"] == {"contents": "read"}
    for name, job in flow["jobs"].items():
        assert job.get("permissions", {"contents": "read"}) == {"contents": "read"}, name
        # skipped wherever a variable is missing
        for variable in VARIABLES:
            assert f"vars.{variable} != ''" in job["if"], (name, variable)
    assert flow["concurrency"]["cancel-in-progress"] is False


def test_the_workflow_imports_the_key_with_the_tested_script():
    yaml = pytest.importorskip("yaml")
    steps = yaml.safe_load(REPO_YML.read_text(encoding="utf-8"))["jobs"]["publish"]["steps"]
    names = [step.get("name") for step in steps]
    step = steps[names.index("Import the signing subkey")]
    assert set(step["env"]) == {"REPO_SIGNING_SUBKEY", "REPO_SIGNING_PASSPHRASE", "REPO_KEY_FPR"}
    lines = step["run"].splitlines()
    # GNUPGHOME is known to the removal steps even when the import is refused
    assert lines == ['export GNUPGHOME="${RUNNER_TEMP}/gnupg"',
                     'echo "GNUPGHOME=${GNUPGHOME}" >> "$GITHUB_ENV"',
                     "tools/repo/import_key.sh"]
    # the key is gone after the build, whatever happened before
    removals = [s for s in steps if "rm -rf \"${RUNNER_TEMP}/gnupg\"" in s.get("run", "")]
    assert len(removals) == 2 and all(s.get("if") == "always()" for s in removals)
    assert names.index("Remove the secret key") < names.index("Verify the repository with the public key only")
    assert names.index("Verify the repository with the public key only") < names.index("Upload to the bucket")


def test_expressions_stay_in_env_blocks():
    yaml = pytest.importorskip("yaml")
    for path in (REPO_YML, RELEASE_YML):
        for job in yaml.safe_load(path.read_text(encoding="utf-8"))["jobs"].values():
            for step in job.get("steps", []):
                assert "${{" not in step.get("run", ""), (path.name, step.get("name"))


def test_release_calls_the_repo_workflow_after_the_release():
    yaml = pytest.importorskip("yaml")
    jobs = yaml.safe_load(RELEASE_YML.read_text(encoding="utf-8"))["jobs"]
    repo = jobs["repo"]
    assert repo["uses"] == "./.github/workflows/repo.yml"
    assert repo["needs"] == "release"
    assert repo["permissions"] == {"contents": "read"}
    assert set(repo["secrets"]) == set(SECRETS)
    for variable in VARIABLES:
        assert f"vars.{variable} != ''" in repo["if"], variable


# --- the summary of the Windows test workflow --------------------------------------


def _summary_script() -> str:
    """The body of the summary step, taken from the file as text."""
    step = WINDOWS_YML.read_text(encoding="utf-8").split("      - name: Summarise the run\n")[1]
    body = step.split("        run: |\n")[1].split("\n      - ")[0]
    return textwrap.dedent(body)


def _case(name: str, kind: str = "", message: str = "", text: str = "", classname: str = "tests.test_a") -> str:
    inner = f"<{kind} message={quoteattr(message)}>{escape(text)}</{kind}>" if kind else ""
    return f"<testcase classname={quoteattr(classname)} name={quoteattr(name)}>{inner}</testcase>"


def _report(*cases: str) -> str:
    failed, errors = (sum(f"<{kind} " in case for case in cases) for kind in ("failure", "error"))
    return (f'<testsuites><testsuite tests="{len(cases)}" failures="{failed}" errors="{errors}" skipped="0">'
            + "".join(cases) + "</testsuite></testsuites>")


class Summary(NamedTuple):
    text: str     # summary.md, which is also what the job summary got
    log: str      # what the step printed
    section: str  # the text under "### Failures and errors"


@pytest.fixture
def summarise(tmp_path):
    def run(junit: str) -> Summary:
        (tmp_path / "tests").mkdir()
        (tmp_path / "tests" / "test_a.py").touch()
        (tmp_path / "junit.xml").write_text(junit, encoding="utf-8")
        (tmp_path / "step.py").write_text(_summary_script(), encoding="utf-8")
        job = tmp_path / "job.md"
        env = {**os.environ, "RUNNER_TEMP": str(tmp_path), "GITHUB_STEP_SUMMARY": str(job),
               "TESTED_COMMIT": "the-commit", "TEST_SELECTION": "", "PYTHONIOENCODING": "utf-8"}
        done = subprocess.run([sys.executable, "step.py"], cwd=tmp_path, env=env, capture_output=True,
                              encoding="utf-8", timeout=60)
        assert (done.returncode, done.stderr) == (0, "")
        text = (tmp_path / "summary.md").read_text(encoding="utf-8")
        assert job.read_text(encoding="utf-8") == text
        section = text.partition("### Failures and errors\n")[2].partition("\n### Skipped\n")[0]
        return Summary(text, done.stdout, section.strip("\n"))
    return run


def test_the_windows_summary_names_the_commit_first(summarise):
    assert summarise(_report()).text.splitlines()[:5] == [
        "## Windows tests", "", "Commit: the-commit", "", "Run: the whole suite."]


def test_the_windows_workflow_keeps_expressions_out_of_its_scripts():
    text = WINDOWS_YML.read_text(encoding="utf-8")
    assert re.findall(r"^ *(.*\$\{\{.*)$", text, re.M) == [
        "TEST_SELECTION: ${{ inputs.selection }}", "TESTED_COMMIT: ${{ github.sha }}"]


def test_the_windows_summary_says_when_nothing_failed(summarise):
    done = summarise(_report(_case("test_ok")))
    assert done.section == "No test failed and none had an error."
    # after the table, before the skip reasons
    assert done.text.index("| 1 | 0 | 0 | 0 |") < done.text.index("### Failures and errors")
    assert done.text.index("### Failures and errors") < done.text.index("Skipped because no headless")


def test_the_windows_summary_shows_a_failure(summarise):
    text = "\n".join([f"line {n}" for n in range(50)] + ["E   " + "x" * 300])
    done = summarise(_report(_case("test_ok"), _case("test_x[a.b]", "failure", "assert 1 == 2\n  + " + "m" * 400,
                                                    text, classname="tests.test_a.TestB")))
    lines = done.section.splitlines()
    assert lines[:5] == ["**Failure**: `tests/test_a.py::TestB::test_x[a.b]`", "",
                         "Message: `" + ("assert 1 == 2 + " + "m" * 400)[:300] + "`", "", "```"]
    assert lines[5:] == [f"line {n}" for n in range(11, 50)] + ["E   " + "x" * 196, "```"]


def test_the_windows_summary_shows_an_error(summarise):
    done = summarise(_report(_case("test_x", "error", "failed on setup", "E   OSError")))
    assert done.section.splitlines() == ["**Error**: `tests/test_a.py::test_x`", "", "Message: `failed on setup`", "",
                                         "```", "E   OSError", "```"]


def test_the_windows_summary_names_a_file_that_was_not_collected(summarise):
    done = summarise(_report(_case("tests.test_a", "error", "collection failure", "E   ImportError", classname="")))
    assert done.section.splitlines()[0] == "**Error**: `tests/test_a.py`"


def test_the_windows_summary_stops_at_25_failures(summarise):
    done = summarise(_report(*(_case(f"test_{n}", "failure", "m", "t") for n in range(30))))
    assert re.findall(r"::test_(\d+)`$", done.section, re.M) == [str(n) for n in range(25)]
    assert done.section.splitlines()[-1] == "5 more not shown here; junit.xml has them all."


def test_the_windows_summary_keeps_report_text_as_data(summarise):
    text = "\n".join(["```", "# not a heading", "````", "::error::one", "  ::error::two", "a ##[error]three"])
    done = summarise(_report(_case("test_x", "failure", "a `b` ``c``", text)))
    lines = done.section.splitlines()
    assert lines[2] == "Message: ``` a `b` ``c`` ```"
    assert lines[4:] == ["`````", *text.splitlines(), "`````"]
    assert not re.search(r"^\s*::|##\[", done.log, re.M)
    assert "| ::error::one\n|   ::error::two\na ## [error]three\n" in done.log


@pytest.mark.parametrize("junit", ["", "<testsuites><testsuite", '<testsuite tests="many"/>'])
def test_the_windows_summary_survives_a_malformed_report(summarise, junit):
    done = summarise(junit)
    assert done.text.count("junit.xml could not be read: ") == 1
    assert "### Failures and errors" not in done.text
    assert "The headless browser probe left no result." in done.text


# --- what README.md says ---------------------------------------------------------


def test_the_source_file_holds_an_address_and_a_fingerprint():
    values = _source()
    assert re.fullmatch(r"https://[a-z0-9.-]+", values["url"])
    assert re.fullmatch(r"[0-9A-F]{4}( [0-9A-F]{4}){9}", values["fingerprint"])


def test_readme_shows_the_fingerprint_of_the_source_file():
    values = _source()
    text = README.read_text(encoding="utf-8")
    grouped = values["fingerprint"]
    compact = grouped.replace(" ", "").lower()
    assert grouped in text.splitlines()
    assert f"sudo rpmkeys --delete {compact}" in text.splitlines()
    # no other fingerprint, whole or grouped, anywhere in the README
    assert set(re.findall(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{40}(?![0-9A-Fa-f])", text)) == {compact}
    assert set(re.findall(r"[0-9A-F]{4}(?: [0-9A-F]{4}){9}", text)) == {grouped}


def test_readme_points_at_the_address_of_the_source_file():
    url = _source()["url"]
    text = README.read_text(encoding="utf-8")
    for needle in (f"{url}/apt/glimta.asc", f"URIs: {url}/apt\\n", f"--from-repofile={url}/rpm/glimta.repo"):
        assert needle in text, needle
    # every address of the repository in the README is this one
    hosts = set(re.findall(r"(https?://[^\s/'\\]+)/(?:apt|rpm)\b", text))
    assert hosts == {url}


def test_readme_does_not_teach_an_unsafe_apt_setup():
    text = README.read_text(encoding="utf-8")
    assert "apt-key" not in text
    assert "trusted=yes" not in text
    assert "Signed-By: /etc/apt/keyrings/glimta.asc" in text
