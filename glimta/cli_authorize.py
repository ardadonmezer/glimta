"""The glimta-scan-authorize command: grant, revoke, or check the permanent
scan authorisation - see glimta/core/authorize.py for the mechanism.

For scripting and for whenever the web UI is not available or not wanted;
the same three actions are also offered inline in the web panel.

Exit codes: 0 success (including `status`, which only reports a fact and
never fails on its own), 1 grant/revoke did not go through.
"""

from __future__ import annotations

import argparse
import os
import sys

from glimta import i18n, messages
from glimta.core import authorize
from glimta.i18n import t

#: The command's own name, not text: it is what the user types.
PROG = "glimta-scan-authorize"

ACTIONS = ("status", "grant", "revoke")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROG,
        description=t("cli.authorize.description"),
    )
    parser.add_argument("action", choices=ACTIONS, help=t("cli.authorize.help.action"))
    parser.add_argument("--lang", metavar="CODE", help=t("cli.help.lang"))
    return parser


def main(argv: list[str] | None = None) -> int:
    # Its REQUIRE_ENV, spelled out: this command loads a fixed set of modules,
    # and the guard for development is not one of them unless it was asked for.
    if os.environ.get("GLIMTA_REQUIRE_OWN_DIRS"):
        from glimta.core.own_dirs import require_own_dirs

        require_own_dirs()
    # Language before the parser, so --help speaks it (see glimta.cli.main).
    i18n.use(i18n.requested(argv))
    parser = build_parser()
    args = parser.parse_args(argv)
    i18n.use(args.lang)

    if args.action == "status":
        # Asks polkit (pkcheck), not the rule file: an unprivileged process
        # cannot read /etc/polkit-1/rules.d/ at all on a real machine (it is
        # root:polkitd, 0750 measured on Ubuntu 26) regardless of the file's
        # own mode - see authorize.is_authorised's docstring. No pkexec, no
        # password prompt: pkcheck answers without escalating.
        username = authorize.current_username()
        granted = authorize.is_authorised()
        if granted is True:
            print(t("cli.authorize.status.granted", user=username))
        elif granted is False:
            print(t("cli.authorize.status.not_granted", user=username))
        else:
            print(t("cli.authorize.status.unknown", user=username))
        return 0

    try:
        authorize.request_via_pkexec(args.action)
    except authorize.AuthorizeCommandFailed as exc:
        # The failure's id and plain values (authorize.failure_reason) are
        # what the message layer words.
        message = messages.describe_authorize_failure(*authorize.failure_reason(exc))
        if sys.stderr is not None:  # not glimta.core.streams: this command's modules are a closed set
            print(t("cli.error_prefix", message=message), file=sys.stderr)
        return 1

    if args.action == "grant":
        print(t("cli.authorize.granted"))
    else:
        print(t("cli.authorize.revoked"))
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
