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


@dataclass
class Network:
    """A single BSS. The primary key is the BSSID, not the SSID - one SSID can
    have many BSSes (the fixture shows "bvj" on nine of them)."""

    bssid: str
    ssid: str | None = None
    hidden: bool = False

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

    # The BSS's "last seen: <n>s [boottime]" reading from `iw scan`, in seconds
    # on the machine's CLOCK_BOOTTIME. Optional: it was added later, and older
    # recordings, scans from an older iw, and anon-json records do not carry it.
    # It exists so consecutive scans of one spot can tell an AP that was really
    # heard this sweep from one served cold out of the kernel's BSS table - the
    # detection-rate metric compares this value between scans. Absent (never
    # measured) is a real state, distinct from a null here, so to_dict() OMITS
    # the key entirely when it is None: a record without the field stays
    # byte-for-byte what it was before the field existed.
    last_seen_boottime_s: float | None = None

    encrypted: bool = False
    security: str | None = None

    # RSN details, WPS and 802.11k/v/r. Optional in the file, and
    # None here means NOT RECORDED - a scan written before these were parsed.
    # A parsed scan always writes a value: mfp "required" | "capable" | "none"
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
    # platform-independent even though the way of finding it out is not.
    associated: bool = False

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
    station_count: int | None = None
    channel_utilisation: int | None = None

    def to_dict(self) -> dict:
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
            "associated": self.associated,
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
        for key in OPTIONAL_SECURITY_FIELDS:
            value = getattr(self, key)
            if value is not None:
                data[key] = list(value) if isinstance(value, list) else value
        return data

    @classmethod
    def from_dict(cls, data: dict) -> "Network":
        """Rebuild a Network from its ``to_dict()`` form.

        Trusting on purpose. It does not check shape - that is
        ``glimta.core.scan_schema``'s job, and splitting validation across both
        would leave two half-checks and no clear contract - and it invents
        nothing. A key that is present is used as-is: ``None`` stays ``None``
        ("measured, unknown"), ``0`` stays ``0`` (a real count). A key that is
        ABSENT is left to the dataclass default, never coerced to a stand-in.
        Keys it does not recognise are dropped, so a record written by a newer
        schema reaches the version check instead of crashing before it.
        """
        known = {f.name for f in fields(cls)}
        return cls(**{key: value for key, value in data.items() if key in known})


@dataclass
class ScanResult:
    """One complete scan.

    `source` keeps mock data from being mistaken for real data. Its contract is
    the SHAPE `<origin>:<detail>`, not any particular origin: `iw:wlp7s0` from
    the Linux scanner, `mock:fixtures/<file>` from a recording, and whatever a
    future platform calls itself. Only the `mock:` prefix carries meaning to
    readers - it is what the MOCK badge and the export check for.
    """

    networks: list[Network] = field(default_factory=list)
    interface: str | None = None
    source: str | None = None
    # Which platform's scanner produced this - "linux" | "windows" | "android".
    # Every JSON export carries it so a file made today stays importable once
    # other platforms exist. Today it is always "linux": the only scanner is
    # the one that parses `iw` output. Windows and Android support come after
    # the first public release and set their own value then.
    source_platform: str = "linux"
    scanned_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds")
    )
    schema_version: int = SCHEMA_VERSION

    def to_dict(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "scanned_at": self.scanned_at,
            "interface": self.interface,
            "source": self.source,
            "source_platform": self.source_platform,
            "networks": [n.to_dict() for n in self.networks],
        }

    @classmethod
    def from_dict(cls, data: dict) -> "ScanResult":
        """Rebuild a ScanResult from its ``to_dict()`` form.

        Same trusting contract as ``Network.from_dict``. ``schema_version`` and
        ``source_platform`` are read from the record rather than defaulted: a
        file carries the platform that produced it, and the reader must not
        relabel an android scan as linux, nor stamp an old record with the
        current schema number.
        """
        known = {f.name for f in fields(cls)}
        kwargs = {key: value for key, value in data.items() if key in known}
        if "networks" in kwargs:
            kwargs["networks"] = [Network.from_dict(n) for n in kwargs["networks"]]
        return cls(**kwargs)
