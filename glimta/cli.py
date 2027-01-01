"""The glimta-scan command: run a scan, print a table or JSON.

Output rule: with --json, stdout contains JSON and nothing else. Warnings, error
messages and informational lines go to stderr so that `glimta-scan --mock --json
| jq` works.

Exit codes:
  0  the scan succeeded
  2  no usable WiFi adapter, or more than one and none chosen; also a bad option
  3  the scan could not be run or failed, including a refused scan
  4  the radio was busy (often NetworkManager); try again in a second
  5  the scan was still running when Glimta stopped waiting, usually an
     unanswered password prompt
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
import unicodedata

from glimta import i18n, messages
from glimta.i18n import t
from glimta.core import export, scan_age, streams
from glimta.core.card_label import without_card_names
from glimta.core.models import Network, ScanResult
from glimta.core.models.frequency import band_for_freq, channel_for_freq
from glimta.core.models.link import Link
from glimta.core.own_dirs import require_own_dirs
from glimta.core.scanner.choice import ScannerSettings, build_scanner, mock_default_fixture, scan_via_options
from glimta.core.scanner.errors import ScannerError
from glimta.core.sorting import sort_networks
from glimta.version import version


#: The command's own name, not text: it is what the user types.
PROG = "glimta-scan"

# Column ORDER is code; only the labels are translated.
TABLE_COLUMNS = ("ssid", "bssid", "band", "channel", "width", "signal",
                 "security", "generation", "age")
INTERFACE_COLUMNS = ("interface", "phy", "type", "bands", "connected_ssid", "channel")


def band_label(band: str | None) -> str | None:
    """"2.4" -> "2.4 GHz". None stays None so the caller renders its own dash."""
    return t(f"band.{band.replace('.', '_')}") if band else None


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROG,
        description=t("cli.scan.description"),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {version()}")
    parser.add_argument(
        "--mock",
        action="store_true",
        help=t("cli.help.mock", default=mock_default_fixture()),
    )
    parser.add_argument(
        "--fixture",
        metavar="FILE",
        help=t("cli.help.fixture"),
    )
    parser.add_argument(
        "--link-fixture",
        metavar="FILE",
        help=t("cli.help.link_fixture"),
    )
    parser.add_argument(
        "--interface",
        metavar="NAME",
        help=t("cli.help.interface"),
    )
    parser.add_argument(
        "--link-interface",
        metavar="NAME",
        help=t("cli.help.link_interface"),
    )
    # The scan routes of this platform's scanner, and its default.
    routes = scan_via_options()
    if routes is not None:
        parser.add_argument(
            "--scan-via",
            choices=routes.choices,
            default=routes.default,
            help=t("cli.help.scan_via", default=routes.default),
        )
    parser.add_argument("--lang", metavar="CODE", help=t("cli.help.lang"))
    parser.add_argument("--json", action="store_true", help=t("cli.help.json"))
    parser.add_argument(
        "--list-interfaces",
        action="store_true",
        help=t("cli.help.list_interfaces"),
    )
    parser.add_argument("--link", action="store_true", help=t("cli.help.link"))
    parser.add_argument(
        "--sort",
        choices=("signal", "ssid", "channel", "bssid"),
        default="signal",
        help=t("cli.help.sort"),
    )
    return parser


def _cell(value) -> str:
    """An unknown field is shown as "-"; no zero or empty stand-in is invented."""
    return t("cell.unknown") if value is None else str(value)


def _ssid_cell(network: Network) -> str:
    """Hidden networks read "hidden" here; the raw data keeps ssid=null."""
    return t("cell.hidden") if network.hidden else _cell(network.ssid)


def _security_cell(network: Network) -> str:
    if network.security is not None:
        return network.security
    return t("cell.encrypted_unknown") if network.encrypted else t("cell.unknown")


def _width_cell(network: Network) -> str:
    if network.width_mhz is None:
        return t("cell.unknown")
    if network.center_freq2_mhz is not None:
        return f"{network.width_mhz}+{network.width_mhz}"  # 80+80
    return str(network.width_mhz)


def _generation_cell(network: Network) -> str:
    if network.generation is None:
        return t("cell.unknown")
    return t("cell.generation", generation=network.generation)


def _signal_cell(network: Network) -> str:
    if network.signal_dbm is None:
        return t("cell.unknown")
    return f"{network.signal_dbm:g}"


def _age_text(age_s: float | None) -> str:
    """How long before the scan was read an entry was last updated: "3 s",
    "2 min", or the unknown sign. How it is counted is glimta.core.scan_age's;
    the page writes the same answer with the same two keys (ageText in
    index.html)."""
    age = scan_age.written_age(age_s)
    if age is None:
        return t("cell.unknown")
    if age.unit == scan_age.MINUTES:
        return t("cell.age_minutes", minutes=age.count)
    return t("cell.age_seconds", seconds=age.count)


def _mostly_old_note(networks: list[Network]) -> str | None:
    """The note on stderr about a scan whose entries are mostly old, or None
    when there is nothing to say."""
    if not scan_age.is_mostly_old(networks):
        return None
    return t("cli.warn.scan_mostly_old", age=_age_text(scan_age.OLD_AFTER_S))


def display_width(text: str) -> int:
    """How many terminal cells ``text`` takes: East Asian Wide and Fullwidth
    characters (CJK, most emoji) two, combining marks and format characters
    (zero width joiner, variation selectors) none, everything else one. Plain
    ASCII is its length, so a table of ASCII is laid out as it always was."""
    width = 0
    for char in text:
        if unicodedata.category(char) in ("Mn", "Me", "Cf"):
            continue
        width += 2 if unicodedata.east_asian_width(char) in ("W", "F") else 1
    return width


def _pad(text: str, width: int) -> str:
    """``text`` filled with spaces to ``width`` cells, as str.ljust does by characters."""
    return text + " " * (width - display_width(text))


def _render_rows(headers: list[str], rows: list[list[str]]) -> str:
    widths = [display_width(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], display_width(cell))

    def line(cells: list[str]) -> str:
        return "  ".join(_pad(cell, widths[i]) for i, cell in enumerate(cells)).rstrip()

    out = [line(headers), "  ".join("-" * w for w in widths)]
    out.extend(line(one_row) for one_row in rows)
    return "\n".join(out)


def render_table(networks: list[Network]) -> str:
    rows = [
        [
            _ssid_cell(n),
            n.bssid,
            _cell(band_label(n.band)),
            _cell(n.channel),
            _width_cell(n),
            _signal_cell(n),
            _security_cell(n),
            _generation_cell(n),
            _age_text(n.age_s),
        ]
        for n in networks
    ]
    return _render_rows([t(f"table.header.{c}") for c in TABLE_COLUMNS], rows)


def _bands_cell(interface) -> str:
    """Bands the card can listen on. Unknown stays "-", never an empty guess."""
    if not interface.bands:
        return t("cell.unknown")
    return t("cell.bands", bands="/".join(interface.bands))


def render_interfaces(interfaces) -> str:
    rows = [
        [
            i.name,
            _cell(i.phy),
            _cell(i.type),
            _bands_cell(i),
            _cell(i.ssid),
            _cell(i.channel),
        ]
        for i in interfaces
    ]
    return _render_rows(
        [t(f"interfaces.header.{c}") for c in INTERFACE_COLUMNS], rows
    )


def _bitrate_cell(bitrate) -> str:
    """Composed from what was parsed; the raw line only when nothing was."""
    return _cell(messages.bitrate(bitrate))


def render_link(link: Link) -> str:
    """Key/value block for the current connection.

    A disconnected interface is a complete answer, not an error, so it prints one
    line and stops rather than a table full of dashes.
    """
    if not link.connected:
        # Two different answers: "this interface is idle" and "no interface is
        # connected at all" (several adapters, none associated - no interface
        # was queried, so none is named).
        return (
            t("link.not_connected")
            if link.interface
            else t("link.no_connected_interface")
        )

    labels = {field: t(f"link.label.{field}") for field in (
        "ssid", "bssid", "links", "mld_address", "interface", "band", "channel", "freq", "signal",
        "signal_avg", "rx_bitrate", "tx_bitrate", "rx_counters", "tx_counters",
        "bss_flags", "dtim", "beacon", "source",
    )}
    rows: list[tuple[str, str]] = [
        (labels["ssid"], t("cell.hidden") if link.hidden else _cell(link.ssid)),
        (labels["bssid"], _cell(link.bssid)),
        *_multi_link_rows(link, labels),
        (labels["interface"], _cell(link.interface)),
        (labels["band"], _cell(band_label(link.band))),
        (labels["channel"], _cell(link.channel)),
        (
            labels["freq"],
            _cell(t("link.freq", freq=link.freq_mhz) if link.freq_mhz else None),
        ),
        (
            labels["signal"],
            _cell(
                t("link.signal", signal=f"{link.signal_dbm:g}")
                if link.signal_dbm is not None
                else None
            ),
        ),
        (
            labels["signal_avg"],
            _cell(
                t("link.signal", signal=f"{link.signal_avg_dbm:g}")
                if link.signal_avg_dbm is not None
                else None
            ),
        ),
        (labels["rx_bitrate"], _bitrate_cell(link.rx)),
        (labels["tx_bitrate"], _bitrate_cell(link.tx)),
        (labels["rx_counters"], _counters_cell(link.rx_bytes, link.rx_packets)),
        (labels["tx_counters"], _counters_cell(link.tx_bytes, link.tx_packets)),
        *([(t("link.label.card_retries"), str(link.retry_counter))] if link.retry_counter is not None else []),
        (labels["bss_flags"], _cell(" ".join(link.bss_flags) if link.bss_flags else None)),
        (labels["dtim"], _cell(link.dtim_period)),
        (
            labels["beacon"],
            _cell(
                t("link.beacon", value=link.beacon_int_tu)
                if link.beacon_int_tu is not None
                else None
            ),
        ),
        (labels["source"], _cell(link.source)),
    ]

    width = max(len(label) for label, _ in rows)
    return "\n".join(f"{label.ljust(width)}  {value}" for label, value in rows)


def _multi_link_rows(link: Link, labels: dict[str, str]) -> list[tuple[str, str]]:
    """The rows only a multi-link connection has: its links, one line each
    under one label, and the address of the connection as a whole, which is no
    BSSID and stands under its own label."""
    if link.mld_address is None:
        return []
    lines = [t("link.link_row", id=_cell(part.link_id), band=_cell(band_label(band_for_freq(part.freq_mhz))),
               ch=_cell(channel_for_freq(part.freq_mhz)), bssid=_cell(part.bssid)) for part in link.links]
    first, *rest = lines or [t("cell.unknown")]
    return [(labels["links"], first), *(("", line) for line in rest), (labels["mld_address"], link.mld_address)]


def _counters_cell(byte_count: int | None, packets: int | None) -> str:
    """One of the two may be unknown - a system that counts frames and no
    bytes - and has the unknown sign in its own place."""
    if byte_count is None and packets is None:
        return t("cell.unknown")
    return t("link.counters", bytes=_cell(byte_count), packets=_cell(packets))


def _summary(result: ScanResult) -> str:
    return t("cli.summary", 
        # The pluralised piece, not the number: "1 network, 0 hidden".
        total=t("cli.count_networks", count=len(result.networks)),
        hidden=sum(1 for n in result.networks if n.hidden),
        unknown_generation=sum(1 for n in result.networks if n.generation is None),
        interface=_cell(result.interface),
        source=_cell(result.source),
    )


def main(argv: list[str] | None = None) -> int:
    require_own_dirs()
    # The language is chosen before the parser is built, so the help text is
    # in the language asked for (--lang on the command line, else the
    # environment); the parsed value is applied again in case argparse saw a
    # form i18n.requested() does not read (an abbreviation).
    i18n.use(i18n.requested(argv))
    parser = build_parser()
    args = parser.parse_args(argv)
    i18n.use(args.lang)
    # The CLI's voice is the sentence it prints on stderr (messages.describe,
    # below). Core logs the same failures for a server's log - a parser that
    # raised, as one line (glimta.core.scanner.iwtext.parsed) - and with no
    # handler configured, logging's last-resort handler would print that
    # line on the terminal, above the sentence. A NullHandler on
    # the "glimta" logger is the one configuration this program makes:
    # nothing of the log reaches the terminal, the sentence does.
    logging.getLogger("glimta").addHandler(logging.NullHandler())

    if (args.fixture or args.link_fixture) and not args.mock:
        parser.error(t("cli.fixture_needs_mock"))

    try:
        # Built inside the try: a platform with no scanner is said like any
        # other scanner failure, with its own exit code.
        scanner = build_scanner(
            ScannerSettings(scan_fixture=args.fixture, link_fixture=args.link_fixture,
                            scan_via=getattr(args, "scan_via", None)),
            mock=args.mock,
        )

        if args.list_interfaces:
            interfaces = scanner.interfaces()
            if args.json:
                # The card's own name, not its label (glimta.core.card_label):
                # this is not a scan file, and the name is what --interface takes.
                json.dump(
                    {"interfaces": [i.to_dict() for i in interfaces]},
                    streams.out(),
                    indent=2,
                    ensure_ascii=False,
                )
                streams.out().write("\n")
            else:
                print(render_interfaces(interfaces))
            return 0

        if args.link:
            # --interface selects the SCAN interface and no longer binds this
            # view; without --link-interface the connected one is chosen. Saying
            # so is worth a line: someone who relied on the old behaviour would
            # otherwise see a reading from an interface they did not ask for.
            if args.interface and not args.link_interface:
                print(t("cli.warn.interface_not_link"), file=streams.err())
            link = scanner.link(args.link_interface)
            if args.json:
                json.dump(without_card_names(link.to_dict()), streams.out(), indent=2, ensure_ascii=False)
                streams.out().write("\n")
            else:
                print(render_link(link))
            return 0

        result = scanner.scan(args.interface)
    except ScannerError as exc:
        reading_the_link = args.link and not args.list_interfaces
        describe = messages.describe_link if reading_the_link else messages.describe
        print(
            t("cli.error_prefix", message=describe(exc)),
            file=streams.err(),
        )
        return exc.exit_code

    result.networks = sort_networks(result.networks, args.sort)

    if result.interface is None:
        print(t("cli.warn.no_interface"), file=streams.err())
    # A scan that did not go the scanner's preferred way (scan_via auto)
    # may have asked for a password: said, with the reason, on stderr -
    # with --json too, where stdout carries JSON only. Which sentence, and
    # whether there is one at all, is the message layer's answer
    # (messages.scan_route_note): a route with no reason needs no note.
    route = scanner.last_route
    note = messages.scan_route_note(route.reason, result.interface) if route is not None else None
    # Which way the results were read is said the same way, and only when it
    # was not the scanner's preferred one. So is a scan whose entries are
    # mostly old: the table shows the ages and marks none of them.
    for line in (note, messages.scan_text_note(scanner.last_scan_read_text),
                 _mostly_old_note(result.networks)):
        if line is not None:
            print(line, file=streams.err())

    if args.json:
        streams.out().write(export.scan_to_json(result.to_record()))
    else:
        print(render_table(result.networks))
        print()
        print(_summary(result))
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
