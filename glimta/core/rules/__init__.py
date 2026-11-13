"""The rule engine: deterministic findings from a scan.

Rule ids, class names, reason codes and thresholds are fixed (the CATALOG_*
tuples below and glimta.core.rules.constants). The engine runs on the client,
on raw data; its only consumer is Hedy, and it has no output of its own on
screen.
"""

from __future__ import annotations

from glimta.core.models import Network
from glimta.core.models.link import Link
from glimta.core.rules import candidates, overlap, security, single
from glimta.core.rules.model import Findings
from glimta.core.rules.series import CATALOG_SERIES, evaluate_series  # noqa: F401
from glimta.core.rules.walk import CATALOG_WALK, evaluate_walktest  # noqa: F401
from glimta.core.rules.subject import find_subject
from glimta.core.scanner.phy_parser import PhyBands

CATALOG_R1 = (
    "signal.connected",
    "signal.drop_prone",
    "link.width_vs_advertised",
    "band.better_option",
    "band.weak_high_band_tradeoff",
    "width.narrow_high_band",
    "generation.connected",
    "own.summary",
    "own.stronger_same_band",
    "own.stronger_other_band",
    "own.all_weak",
    "load.connected",
    "channel.dfs",
)

CATALOG_R2 = (
    "overlap.connected",
    "overlap.width_24_40",
    "plan.channel_24",
    "density.band",
)

CATALOG_R3 = ("channel.candidates",)

CATALOG_R4 = ("security.own", "security.consistency")

# Every rule evaluate_scan runs; each is always present in its results.
CATALOG = CATALOG_R1 + CATALOG_R2 + CATALOG_R3 + CATALOG_R4


def evaluate_scan(
    networks: list[Network],
    link: Link | None = None,
    phy: PhyBands | None = None,
    picked_ssid: str | None = None,
) -> Findings:
    """Every single-scan rule over one scan. `phy` is the scanning card's
    `iw phy` entry; None is a normal answer (no flags recorded, or the card
    could not be matched) and only changes channel.dfs's basis."""
    networks = list(networks)
    s = find_subject(networks, link, picked_ssid)
    results = {
        "signal.connected": single.signal_connected(s),
        "signal.drop_prone": single.signal_drop_prone(s),
        "link.width_vs_advertised": single.link_width_vs_advertised(s),
        "band.better_option": single.band_better_option(s),
        "band.weak_high_band_tradeoff": single.band_weak_high_band_tradeoff(s),
        "width.narrow_high_band": single.width_narrow_high_band(s),
        "generation.connected": single.generation_connected(s, networks),
        "own.summary": single.own_summary(s),
        "own.stronger_same_band": single.own_stronger_same_band(s),
        "own.stronger_other_band": single.own_stronger_other_band(s),
        "own.all_weak": single.own_all_weak(s),
        "load.connected": single.load_connected(s),
        "channel.dfs": single.channel_dfs(s, phy),
        "overlap.connected": overlap.overlap_connected(s, networks),
        "overlap.width_24_40": overlap.overlap_width_24_40(s),
        "plan.channel_24": overlap.plan_channel_24(s, networks),
        "density.band": overlap.density_band(s, networks),
        "channel.candidates": candidates.channel_candidates(s, networks, phy),
        "security.own": security.security_own(s),
        "security.consistency": security.security_consistency(s),
    }
    return Findings(subject=s, results=results)
