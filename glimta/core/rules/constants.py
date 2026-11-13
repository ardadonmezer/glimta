"""Every threshold the rule engine applies, in one place.

The names and values here are the specification. The playbooks never see
these numbers - they see the class a rule derived from them - so changing one
is a change here, nowhere else.

Class boundaries are closed from below: a signal of exactly -67 dBm is
"adequate", exactly -72 is "usable", exactly -80 is "weak".
"""

from __future__ import annotations

# Overlap counting ignores anything weaker than this.
FLOOR_DBM = -82
STRONG_DBM = -67

# signal.connected classes: adequate >= -67 > usable >= -72 > weak >= -80 > very_weak.
ADEQUATE_DBM = -67
USABLE_DBM = -72
WEAK_DBM = -80

DROP_PRONE_DBM = -75
LATE_ROAM_DBM = -75
# band.better_option: an own 5/6 GHz BSS at least this strong.
ALT_BAND_DBM = -70
# band.weak_high_band_tradeoff: connected on 5/6 GHz below this.
WEAK_HIGH_BAND_DBM = -75
# How much stronger another own BSS must be (scan signal against scan signal).
OWN_BETTER_DB = 10
UNSTABLE_RANGE_DB = 15

# load.connected, in percent of the channel: low < 50 <= busy <= 70 < heavy.
LOAD_BUSY_PCT = 50
LOAD_HEAVY_PCT = 70

PINGPONG_S = 60
CHANGE_MEDIUM_DELTA = 3
# near_edge: within this many dB of a signal class boundary.
NEAR_EDGE_DB = 2

# generation.connected: <= 3 legacy, 4 limited, >= 5 current.
LEGACY_MAX_GENERATION = 3
LIMITED_GENERATION = 4

PLAN_SHARE = 0.6
DENSE_24_COUNT = 10
DROP_ALT_OWN_DBM = -75
