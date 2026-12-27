"""Glimta data model: a single BSS (Network) and one scan result (ScanResult).

The guiding principle is honesty: any field that cannot be derived stays None,
with no guessing and no interpolation. How an unknown value is displayed is the
presentation layer's problem, not the model's.

Data contract:
- Hidden network: ssid=None (null in JSON), hidden=True. The string "hidden" is
  never written into the raw data; the CLI and the web page render it.
- Encrypted but the security type cannot be derived: encrypted=True,
  security=None.
"""

from __future__ import annotations

from dataclasses import dataclass, field, fields
from datetime import datetime, timezone

# 2: generation_basis became structured data ({"ie": ..., "ignored": ...})
# instead of an English sentence, and the CSV export gained two columns in its
# place.
# 3: added vendor / vendor_basis (the manufacturer behind the BSSID's OUI, or
# one inferred from a globally-administered sibling in the same scan) and
# station_count / channel_utilisation (from the BSS Load element). The CSV
# export does not change in this bump - that is a later step.
SCHEMA_VERSION = 3

#: The source_platform word of a record made by Linux's scanner - the one
#: place it is spelled. Scanner.platform's default and the iw text
#: scanner's word (glimta.core.scanner), and ScanResult's default below.
PLATFORM_LINUX = "linux"

# Written only when recorded. Adding them did not bump the schema: they
# are optional keys, and a reader that does not know them drops them.
OPTIONAL_SECURITY_FIELDS = (
    "mfp",
    "group_cipher",
    "pairwise_ciphers",
    "akm_suites",
    "wps",
    "rm_neighbor_report",
    "bss_transition",
    "ft",
)

#: The two fields of the Basic Multi-Link element, in the order a record has
#: them. Which of the keys a record has is Network.mld_keys' to say.
MLD_FIELDS = ("mld_address", "mlo_link_id")

#: The two fields of the BSS Load element. Null says that the access point
#: does not send the element (Network.unsaid).
BSS_LOAD_FIELDS = ("station_count", "channel_utilisation")

#: The lists in which a record says that a field does not apply, or could not
#: be collected. A network has the first only. A field in one of them has no
#: key of its own where the list stands, and an empty list is not written.
NOT_APPLICABLE_KEY = "not_applicable_fields"
NOT_AVAILABLE_KEY = "not_available_fields"


def as_printed(octets: bytes) -> str:
    """The octets of a name the way iw prints them: printable ASCII as
    itself, a space at either end, a backslash and every other octet as
    ``\\xNN``."""
    last = len(octets) - 1
    return "".join(
        chr(octet) if 0x21 <= octet <= 0x7E and octet != 0x5C or octet == 0x20 and 0 < at < last
        else f"\\x{octet:02x}"
        for at, octet in enumerate(octets)
    )


@dataclass(frozen=True)
class ElementList:
    """What a scanner that has a BSS's element bytes knows of the list."""

    #: Whether any element was received.
    received: bool
    #: Whether it has the SSID and the Supported Rates element, so that an
    #: element not in it was not sent.
    whole: bool
    #: Whether a Basic Multi-Link element is in it, readable or not.
    multi_link: bool
    #: Whether the network sent no name: other elements came, none of them is
    #: the SSID element, and the list does not end inside an element.
    no_name: bool = False


@dataclass
class Network:
    """A single BSS. The primary key is the BSSID, not the SSID - one SSID can
    have many BSSes (the fixture shows "bvj" on nine of them)."""

    bssid: str
    ssid: str | None = None
    hidden: bool = False
    # The octets of a name that is not valid UTF-8, two lower-case hex digits
    # each. `ssid` is then the text the application shows for them
    # (as_printed), and to_dict() has that text alone; a written record has
    # the octets and no text (to_record).
    ssid_hex: str | None = None

    freq_mhz: int | None = None
    band: str | None = None
    channel: int | None = None
    # Where the channel came from: "ds" | "ht" | "freq" | None
    channel_source: str | None = None
    width_mhz: int | None = None
    # The frequency the channel is centred on - NOT the primary channel
    # frequency. At 80/160 MHz the centre comes from the CCFS fields of the VHT
    # operation IE, or on 6 GHz - where no VHT operation IE exists - from HE
    # Operation. Spectrum bells are drawn around this value.
    center_freq_mhz: int | None = None
    # Centre of the second segment for 80+80; None in every other case.
    center_freq2_mhz: int | None = None
    # Which element the centre was read from, and how firmly:
    #   "vht" | "ht" | "primary"
    #   "he-6ghz"          - HE Operation's 6 GHz field STATED the width
    #   "he-6ghz-inferred" - the same field said "160 or 80+80" and the width
    #                        was worked out from the segment pair
    #   "eht-6ghz"         - EHT Operation Info stated the width. 802.11be has
    #                        no ambiguous width code, so there is no inferred
    #                        counterpart to this one: the field says 320, or
    #                        160, or nothing usable.
    # The last two are one code rather than one plus a flag because this field
    # already travels through the JSON and CSV exports; a second column would
    # have to be added to both to say the same thing.
    center_source: str | None = None

    signal_dbm: float | None = None

    # The platform's last update of its entry for this BSS, in seconds on the
    # machine's CLOCK_BOOTTIME: the "last seen: <n>s [boottime]" reading of
    # `iw scan`. Not necessarily the moment a frame was heard - a driver may
    # stamp the entry when it reports it. Optional: it was added later, and older
    # recordings, scans from an older iw, and anon-json records do not carry it.
    # It exists so consecutive scans of one spot can tell an AP whose entry was
    # updated since the scan before from one served unchanged out of the
    # kernel's BSS table - the detection-rate metric compares this value between scans. Absent (never
    # measured) is a real state, distinct from a null here, so to_dict() OMITS
    # the key entirely when it is None: a record without the field stays
    # byte-for-byte what it was before the field existed.
    last_seen_boottime_s: float | None = None
    # How long before the scan result was read the platform last updated its
    # entry for this BSS, in seconds: the machine's CLOCK_BOOTTIME at the read minus
    # last_seen_boottime_s, to the millisecond (glimta.core.scanner.iwtext,
    # IwTextScanner.scan). None when either side is unknown - no boottime line, a
    # platform without CLOCK_BOOTTIME, a scanner that cannot say when it read
    # - or when the difference would be negative. Omitted from to_dict() when
    # None, for the reason above.
    age_s: float | None = None

    # None is "nothing was heard that would say": no RSN or WPA element in a
    # list that is not whole, and no capability field. A record then has
    # neither of the two keys.
    encrypted: bool | None = False
    security: str | None = None

    # RSN details, WPS and 802.11k/v/r. Optional in the file, and
    # None here means NOT RECORDED - a scan written before these were parsed,
    # or a BSS whose element list is not whole and does not have the element.
    # A whole one always gives a value: mfp "required" | "capable" | "none"
    # (RSN present, neither bit) | "no_rsn"; group_cipher a suite name or
    # "no_rsn"; the lists empty when there is no RSN element. Suite names are
    # canonical, from the closed list in glimta.core.scanner.suites ("PSK",
    # "SAE", "FT-SAE", "CCMP-128"); a suite outside it is its raw selector
    # ("00-0F-AC:21"). Older scan files, written before the names were made
    # canonical, carry iw's spelling instead ("FT/SAE", "CCMP") - not migrated,
    # never shared.
    # rm_neighbor_report is 802.11k, bss_transition 802.11v, ft 802.11r (an
    # "FT-" AKM). Like last_seen_boottime_s, to_dict() omits them when None,
    # so an old record round-trips byte for byte.
    mfp: str | None = None
    group_cipher: str | None = None
    pairwise_ciphers: list[str] | None = None
    akm_suites: list[str] | None = None
    wps: bool | None = None
    rm_neighbor_report: bool | None = None
    bss_transition: bool | None = None
    ft: bool | None = None

    # 4/5/6/7, or None when it cannot be derived. generation_basis is always
    # filled in so the inference can be retraced: {"ie": which element decided
    # it, "ignored": which one was deliberately not believed}. Data rather than
    # a sentence - the wording belongs to whoever is showing it, and a fixed
    # English string here could not be translated or read programmatically.
    generation: int | None = None
    generation_basis: dict | None = None

    # Whether this BSS is the one the machine is associated with. `iw` marks it
    # with an "-- associated" suffix on the BSS line; another platform would
    # learn it from a separate query and match on the BSSID. The fact is
    # platform-independent even though the way of finding it out is not. None is
    # "the platform did not say", which is not "no": to_dict() omits the key
    # then, and from_dict() reads an absent key as None. A Network built in code
    # without the argument says False, as it always has.
    associated: bool | None = False

    # The manufacturer behind the BSSID. `vendor` is the organization name from
    # the IEEE OUI registry, or None when it cannot be determined. `vendor_basis`
    # is always one of "oui" (read from this BSSID's own OUI),
    # "inferred-from-bssid" (this BSSID is locally administered and the name was
    # borrowed from a globally-administered sibling seen in the SAME scan) or
    # "unknown" (neither worked) - the vocabulary lives in glimta.core.vendor.
    # It is never absent, because every BSS has a BSSID; only `vendor` can be
    # None. Same "code, not prose" rule as generation_basis and center_source.
    vendor: str | None = None
    vendor_basis: str = "unknown"

    # From the 802.11e BSS Load element. `station_count` is how many stations
    # are associated with the AP; `channel_utilisation` is iw's raw 0-255
    # numerator (it always reports "N/255"), kept undivided so a reader can take
    # the percentage themselves. Both are None when the AP does not publish the
    # element - which is NOT the same as station_count == 0, a real value.
    # Where the list of elements is not whole, nobody knows whether it does:
    # `unsaid` names those of the two that nothing is said about, and a record
    # has no key for them while they are None. It is itself never written.
    station_count: int | None = None
    channel_utilisation: int | None = None
    unsaid: tuple[str, ...] = ()

    # From the Basic Multi-Link element of a WiFi 7 access point: the address of
    # the multi-link device this BSS is a link of - an address of its own, not a
    # BSSID - and which link it is, 0 to 14. `mld_keys` names those of the two a
    # record has a key for, and is itself never written. A scan writes both when
    # the address was read, the link id as null when it alone could not be, and
    # neither otherwise; a file may have either key, with null too, and keeps
    # what it has. A value whose name is not in it is not written.
    mld_address: str | None = None
    mlo_link_id: int | None = None
    mld_keys: tuple[str, ...] = ()

    # The fields that do not apply to this BSS, by name: a record lists them
    # under NOT_APPLICABLE_KEY and has no key for them.
    not_applicable: tuple[str, ...] = ()
    # What is known of the element list this was read from; None where there
    # is none to know of - iw's text, a file. Never written.
    elements: ElementList | None = field(default=None, compare=False, repr=False)

    def to_dict(self) -> dict:
        """The network as the page gets it. What a file gets is to_record()."""
        data = {
            "bssid": self.bssid,
            "ssid": self.ssid,
            "hidden": self.hidden,
            "freq_mhz": self.freq_mhz,
            "band": self.band,
            "channel": self.channel,
            "channel_source": self.channel_source,
            "width_mhz": self.width_mhz,
            "center_freq_mhz": self.center_freq_mhz,
            "center_freq2_mhz": self.center_freq2_mhz,
            "center_source": self.center_source,
            "signal_dbm": self.signal_dbm,
            "encrypted": self.encrypted,
            "security": self.security,
            "generation": self.generation,
            "generation_basis": self.generation_basis,
            **({} if self.associated is None else {"associated": self.associated}),
            "vendor": self.vendor,
            "vendor_basis": self.vendor_basis,
            "station_count": self.station_count,
            "channel_utilisation": self.channel_utilisation,
        }
        # Omitted, not null, when never measured: a scan that does not carry this
        # field serialises exactly as it did before the field existed, so
        # existing records, the schema check and every consumer are untouched.
        if self.last_seen_boottime_s is not None:
            data["last_seen_boottime_s"] = self.last_seen_boottime_s
        if self.age_s is not None:
            data["age_s"] = self.age_s
        for key in OPTIONAL_SECURITY_FIELDS:
            value = getattr(self, key)
            if value is not None:
                data[key] = list(value) if isinstance(value, list) else value
        for key in MLD_FIELDS:
            if key in self.mld_keys:
                data[key] = getattr(self, key)
        return data

    def to_record(self) -> dict:
        """The network as a file holds it: to_dict(), but for

        - a name that is not valid UTF-8, which is null with its octets in
          ``ssid_hex``;
        - what nothing is said about, which has no key: the fields of
          ``unsaid``, and both of ``encrypted`` and ``security`` where the
          first is None;
        - what does not apply, which is named in ``not_applicable_fields``
          and has no key.
        """
        data = self.to_dict()
        for key in (*self.unsaid, *(("encrypted", "security") if self.encrypted is None else ())):
            if data.get(key) is None:
                data.pop(key, None)
        if self.ssid_hex is not None:
            head = {"bssid": data.pop("bssid"), "ssid": None, "ssid_hex": self.ssid_hex}
            del data["ssid"]
            data = {**head, **data}
        if self.not_applicable:
            data = _without(data, self.not_applicable)
            data[NOT_APPLICABLE_KEY] = list(self.not_applicable)
        return data

    @classmethod
    def from_dict(cls, data: dict) -> "Network":
        """Rebuild a Network from its ``to_record()`` or ``to_dict()`` form.

        Trusting on purpose. It does not check shape - that is
        ``glimta.core.scan_schema``'s job, and splitting validation across both
        would leave two half-checks and no clear contract - and it invents
        nothing. A key that is present is used as-is: ``None`` stays ``None``
        ("measured, unknown"), ``0`` stays ``0`` (a real count). A key that is
        ABSENT is left to the dataclass default, never coerced to a stand-in -
        but for ``associated``, whose absent key is how to_dict() writes None.
        ``mld_keys`` is which of its keys the record has, ``unsaid`` which it
        has not, ``not_applicable`` its list of that meaning, ``encrypted``
        is None in a record that has neither that key nor ``security``, and
        the name of a record with ``ssid_hex`` is the text a scan shows for
        those octets.
        Keys it does not recognise are dropped, so a record written by a newer
        schema reaches the version check instead of crashing before it.
        """
        known = {f.name for f in fields(cls)} - {"elements"}
        read = {key: value for key, value in data.items() if key in known}
        read["mld_keys"] = tuple(key for key in MLD_FIELDS if key in data)
        read["unsaid"] = tuple(key for key in BSS_LOAD_FIELDS if key not in data)
        read["not_applicable"] = tuple(data.get(NOT_APPLICABLE_KEY) or ())
        if "encrypted" not in data and "security" not in data:
            read["encrypted"] = None
        if read.get("ssid_hex") is not None:
            read["ssid"] = as_printed(bytes.fromhex(read["ssid_hex"]))
        return cls(**{"associated": None, **read})


def _without(data: dict, names: tuple[str, ...]) -> dict:
    return {key: value for key, value in data.items() if key not in names}


@dataclass
class ScanResult:
    """One complete scan.

    `source` keeps mock data from being mistaken for real data. Its contract is
    the SHAPE `<origin>:<detail>`, not any particular origin: `iw:wlp7s0` from
    the Linux scanner, `mock:<file name>` from a recording (the name only,
    never a path), and whatever a future platform calls itself. Only the
    `mock:` prefix carries meaning to readers - it is what the MOCK badge and
    the export check for.
    """

    networks: list[Network] = field(default_factory=list)
    interface: str | None = None
    source: str | None = None
    # Which platform's scanner produced this - "linux" | "windows" | "android".
    # Every JSON export carries it so a file made today stays importable once
    # other platforms exist. The scanner says it (Scanner.platform) and sets
    # it on the results it builds. A result built without the field carries
    # this default, PLATFORM_LINUX - what every record has always said.
    source_platform: str = PLATFORM_LINUX
    scanned_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds")
    )
    schema_version: int = SCHEMA_VERSION
    # The fields that apply to no network of this scan or not to the scan
    # itself, and those that could not be collected in it, by name: a record
    # lists them (NOT_APPLICABLE_KEY, NOT_AVAILABLE_KEY) and has no key for them.
    not_applicable: tuple[str, ...] = ()
    not_available: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        """The scan as the page gets it. What a file gets is to_record()."""
        return {
            "schema_version": self.schema_version,
            "scanned_at": self.scanned_at,
            "interface": self.interface,
            "source": self.source,
            "source_platform": self.source_platform,
            "networks": [n.to_dict() for n in self.networks],
        }

    def to_record(self) -> dict:
        """The scan as a file holds it (Network.to_record), with its two
        lists; a field in one of them has no key, in the scan or a network."""
        listed = self.not_applicable + self.not_available
        data = _without(self.to_dict(), listed)
        data["networks"] = [_without(n.to_record(), listed) for n in self.networks]
        for key, names in ((NOT_APPLICABLE_KEY, self.not_applicable), (NOT_AVAILABLE_KEY, self.not_available)):
            if names:
                data[key] = list(names)
        return data

    @classmethod
    def from_dict(cls, data: dict) -> "ScanResult":
        """Rebuild a ScanResult from its ``to_record()`` or ``to_dict()`` form.

        Same trusting contract as ``Network.from_dict``. ``schema_version`` and
        ``source_platform`` are read from the record rather than defaulted: a
        file carries the platform that produced it, and the reader must not
        relabel an android scan as linux, nor stamp an old record with the
        current schema number.
        """
        known = {f.name for f in fields(cls)}
        kwargs = {key: value for key, value in data.items() if key in known}
        kwargs["not_applicable"] = tuple(data.get(NOT_APPLICABLE_KEY) or ())
        kwargs["not_available"] = tuple(data.get(NOT_AVAILABLE_KEY) or ())
        if "networks" in kwargs:
            kwargs["networks"] = [Network.from_dict(n) for n in kwargs["networks"]]
        return cls(**kwargs)
