"""What a physical card can listen on: its bands and, per band, its channels
with their regulatory flags.

These are models: the capability object, the rule engine and the AI-analysis
payload read them. Filling them from `iw phy` output is the parser's business
(glimta.core.scanner.phy_parser.parse_iw_phy).
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class PhyChannel:
    """One frequency line of `iw phy`, with its regulatory flags."""

    freq_mhz: int
    channel: int
    disabled: bool
    no_ir: bool
    radar: bool


@dataclass
class PhyBands:
    """What one physical card can do, as far as listening is concerned."""

    phy: str
    index: int | None = None
    bands: list[str] = field(default_factory=list)
    # Per band, every frequency line in iw's order - disabled ones included,
    # marked as such. The one source of truth; `counts` is derived from it.
    channels: dict[str, list[PhyChannel]] = field(default_factory=dict)

    @property
    def counts(self) -> dict[str, dict[str, int]]:
        """Per band: how many frequencies are usable, and how many were
        excluded or merely restricted. "5 GHz, but every channel needs DFS" is
        a different situation from "5 GHz, wide open", and the counts say so.
        no_ir and radar are counted among the usable ones only."""
        counts: dict[str, dict[str, int]] = {}
        for band, channels in self.channels.items():
            usable = [c for c in channels if not c.disabled]
            counts[band] = {
                "usable": len(usable),
                "disabled": len(channels) - len(usable),
                "no_ir": sum(c.no_ir for c in usable),
                "radar": sum(c.radar for c in usable),
            }
        return counts
