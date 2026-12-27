"""Who may open a file on Windows, read from its ACL. Read-only.

Windows decides access by a file's discretionary ACL (DACL), not by mode
bits, so a test of "only this user may read it" measures the DACL. Every
account is named by its SID string, never by name: group names are
translated ("Administratörer", "Administrateurs"), SIDs are not.

ctypes and the standard library only. Nothing here changes a security
descriptor. Importable on any platform; the functions work on Windows only.
"""

from __future__ import annotations

import ctypes
from dataclasses import dataclass
from pathlib import Path

#: The accounts a private file may name besides its owner's user SID.
SYSTEM = "S-1-5-18"
ADMINISTRATORS = "S-1-5-32-544"
OWNER_RIGHTS = "S-1-3-4"
#: Accounts the tests plant or meet as the "wider" ones.
EVERYONE = "S-1-1-0"
USERS = "S-1-5-32-545"
AUTHENTICATED_USERS = "S-1-5-11"

_SE_FILE_OBJECT = 1
_OWNER_SECURITY_INFORMATION = 0x1
_DACL_SECURITY_INFORMATION = 0x4
_SE_DACL_PROTECTED = 0x1000
_ACCESS_ALLOWED_ACE_TYPE = 0
_INHERITED_ACE = 0x10
_TOKEN_QUERY = 0x0008
_TOKEN_USER = 1


@dataclass(frozen=True)
class Entry:
    """One access-allowed entry: who, what (the access mask), and whether
    it came down from the folder above."""

    sid: str
    mask: int
    inherited: bool


@dataclass(frozen=True)
class Dacl:
    owner: str
    #: True when the list does not inherit from the folder above.
    protected: bool
    allows: tuple[Entry, ...]

    def sids(self) -> set[str]:
        return {entry.sid for entry in self.allows}


class _AceHeader(ctypes.Structure):
    _fields_ = [("AceType", ctypes.c_ubyte), ("AceFlags", ctypes.c_ubyte), ("AceSize", ctypes.c_ushort)]


class _AccessAllowedAce(ctypes.Structure):
    _fields_ = [("Header", _AceHeader), ("Mask", ctypes.c_uint32), ("SidStart", ctypes.c_uint32)]


class _Acl(ctypes.Structure):
    _fields_ = [("AclRevision", ctypes.c_ubyte), ("Sbz1", ctypes.c_ubyte), ("AclSize", ctypes.c_ushort),
                ("AceCount", ctypes.c_ushort), ("Sbz2", ctypes.c_ushort)]


def _api():
    from ctypes import wintypes

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32.GetNamedSecurityInfoW.argtypes = [
        wintypes.LPCWSTR, ctypes.c_int, wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi32.GetNamedSecurityInfoW.restype = wintypes.DWORD
    advapi32.GetSecurityDescriptorControl.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(ctypes.c_ushort), ctypes.POINTER(wintypes.DWORD)]
    advapi32.GetSecurityDescriptorControl.restype = wintypes.BOOL
    advapi32.GetAce.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p)]
    advapi32.GetAce.restype = wintypes.BOOL
    advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
    advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
    advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    advapi32.OpenProcessToken.restype = wintypes.BOOL
    advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    advapi32.GetTokenInformation.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    return advapi32, kernel32


def _sid_string(advapi32, kernel32, psid) -> str:
    from ctypes import wintypes

    text = wintypes.LPWSTR()
    if not advapi32.ConvertSidToStringSidW(psid, ctypes.byref(text)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return text.value
    finally:
        kernel32.LocalFree(text)


def read_dacl(path: Path | str) -> Dacl:
    """The owner, the protected flag and the access-allowed entries of
    ``path``'s DACL. A NULL DACL (no list at all: everyone may do
    everything) is reported as one entry for Everyone with every right."""
    from ctypes import wintypes

    advapi32, kernel32 = _api()
    owner = ctypes.c_void_p()
    dacl = ctypes.c_void_p()
    descriptor = ctypes.c_void_p()
    status = advapi32.GetNamedSecurityInfoW(
        str(path), _SE_FILE_OBJECT, _OWNER_SECURITY_INFORMATION | _DACL_SECURITY_INFORMATION,
        ctypes.byref(owner), None, ctypes.byref(dacl), None, ctypes.byref(descriptor))
    if status != 0:
        raise ctypes.WinError(status)
    try:
        control = ctypes.c_ushort()
        revision = wintypes.DWORD()
        if not advapi32.GetSecurityDescriptorControl(descriptor, ctypes.byref(control), ctypes.byref(revision)):
            raise ctypes.WinError(ctypes.get_last_error())
        protected = bool(control.value & _SE_DACL_PROTECTED)
        owner_sid = _sid_string(advapi32, kernel32, owner)
        if not dacl.value:
            return Dacl(owner_sid, protected, (Entry(EVERYONE, 0xFFFFFFFF, False),))
        entries = []
        count = _Acl.from_address(dacl.value).AceCount
        for index in range(count):
            ace = ctypes.c_void_p()
            if not advapi32.GetAce(dacl, index, ctypes.byref(ace)):
                raise ctypes.WinError(ctypes.get_last_error())
            header = _AceHeader.from_address(ace.value)
            if header.AceType != _ACCESS_ALLOWED_ACE_TYPE:
                continue
            allowed = _AccessAllowedAce.from_address(ace.value)
            sid = ace.value + _AccessAllowedAce.SidStart.offset
            entries.append(Entry(_sid_string(advapi32, kernel32, sid), allowed.Mask,
                                 bool(header.AceFlags & _INHERITED_ACE)))
        return Dacl(owner_sid, protected, tuple(entries))
    finally:
        kernel32.LocalFree(descriptor)


def current_user_sid() -> str:
    """The SID of the user this process runs as, from its token."""
    from ctypes import wintypes

    advapi32, kernel32 = _api()
    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), _TOKEN_QUERY, ctypes.byref(token)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        size = wintypes.DWORD()
        advapi32.GetTokenInformation(token, _TOKEN_USER, None, 0, ctypes.byref(size))
        buffer = ctypes.create_string_buffer(size.value)
        if not advapi32.GetTokenInformation(token, _TOKEN_USER, buffer, size, ctypes.byref(size)):
            raise ctypes.WinError(ctypes.get_last_error())
        # TOKEN_USER starts with SID_AND_ATTRIBUTES, whose first field is the PSID.
        psid = ctypes.c_void_p.from_buffer(buffer).value
        return _sid_string(advapi32, kernel32, psid)
    finally:
        kernel32.CloseHandle(token)


def private_sids() -> set[str]:
    """Who a private file may name: this user, SYSTEM, Administrators and
    OWNER RIGHTS (the owner, whoever that is)."""
    return {current_user_sid(), SYSTEM, ADMINISTRATORS, OWNER_RIGHTS}


def outsiders(path: Path | str) -> list[Entry]:
    """The allow entries of ``path`` that name anyone outside private_sids()."""
    allowed = private_sids()
    return [entry for entry in read_dacl(path).allows if entry.sid not in allowed]


def assert_private_file(path: Path | str) -> None:
    """The Windows form of "0600": the file names nobody outside
    private_sids(), every entry came down from its folder (nothing carried
    over from an older file), and its owner is this user - or
    Administrators, which owns what an elevated process creates."""
    acl = read_dacl(path)
    assert outsiders(path) == [], acl
    assert all(entry.inherited for entry in acl.allows), acl
    assert acl.owner in {current_user_sid(), ADMINISTRATORS}, acl


def assert_private_dir(path: Path | str) -> None:
    """The Windows form of "0700": the folder does not inherit from the one
    above (a protected ACL) and names nobody outside private_sids()."""
    acl = read_dacl(path)
    assert acl.protected, acl
    assert outsiders(path) == [], acl
