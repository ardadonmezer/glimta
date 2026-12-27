"""The Linux scanners' permission flow: the permanent polkit grant of
glimta.core.authorize, as a PermissionFlow (glimta.core.permission_flow).

Everything here is the unprivileged side, and it asks glimta.core.authorize
when it is asked, through the module's attributes - ACTIONS for the
vocabulary, is_authorised for the grant, request_via_pkexec for an action -
so what a test replaces there is what this answers. An action that did not
go through becomes a PermissionFlowFailed carrying the id and plain values
of authorize.failure_reason; the sentence is the message layer's.
"""

from __future__ import annotations

from glimta.core import authorize
from glimta.core.permission_flow import PermissionFlow, PermissionFlowFailed


class PolkitFlow(PermissionFlow):
    """The permanent scan grant: a polkit rule the privileged helper writes
    through pkexec (grant) and removes the same way (revoke)."""

    @property
    def actions(self) -> tuple[str, ...]:
        return authorize.ACTIONS

    def granted(self) -> bool | None:
        return authorize.is_authorised()

    def request(self, action: str) -> None:
        try:
            authorize.request_via_pkexec(action)
        except authorize.AuthorizeCommandFailed as exc:
            reason_id, reason_params = authorize.failure_reason(exc)
            raise PermissionFlowFailed(exc.action, reason_id, reason_params) from exc
