"""A scanner's permission flow: how a standing permission to scan is read,
made and withdrawn, said in plain values.

Scanner.permission_flow answers one of these, or None for a scanner that
has no such flow. The layers above the scanner ask it which actions it
accepts (`actions`), whether a permanent permission is held now
(`granted`), and to carry an action out (`request`); they learn nothing of
the mechanism behind it. An action that did not go through is a
PermissionFlowFailed: the action, an id and the plain values the id's
sentence needs, the way a scanner error names its reason - the sentence is
the message layer's (glimta.messages.describe_authorize_failure).

This module imports the standard library only: the scanner contract
(glimta/core/scanner/base.py) names it for type checking alone, and the
modules that load with the contract stay what they are.
"""

from __future__ import annotations

from abc import ABC, abstractmethod


class PermissionFlowFailed(Exception):
    """An action of a permission flow did not go through. Plain values only:
    the action asked for, the failure's id and the values its sentence
    needs."""

    def __init__(self, action: str, reason_id: str,
                 reason_params: dict[str, object] | None = None) -> None:
        self.action = action
        self.reason_id = reason_id
        self.reason_params = dict(reason_params or {})
        super().__init__(action, reason_id)


class PermissionFlow(ABC):
    """How one scanner's standing permission is read and changed."""

    @property
    @abstractmethod
    def actions(self) -> tuple[str, ...]:
        """The closed tuple of action names `request` accepts."""

    @abstractmethod
    def granted(self) -> bool | None:
        """Whether a permanent permission is held now: True, False, or None
        when it cannot be told. Asks nothing of the user and opens no
        prompt."""

    @abstractmethod
    def request(self, action: str) -> None:
        """Carry `action` (one of `actions`) out, or raise
        PermissionFlowFailed."""
