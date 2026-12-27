# fixtures

`iw` output the tests and the mock run against, and one scan file from another
platform. Most files are recordings with every network name, address, WPS
string and other identifying detail replaced by made-up ones, and with
absolute times moved to a made-up base; a few were written by hand. `recorded.list` names the recordings, one per
line; every other file here was written by hand, except the three `wifi7-client-`
files, whose origin is told below.

The five files `--mock` reads by default are not here: they are package data
in `glimta/core/scanner/mock_fixtures/`, so that an installed Glimta has them.
They are described at the end of this file. `recorded.list` names the two of
them that are recordings by their path from the repository root.

A file name says `<device>-<command>-<detail>`. The device tokens:

- `android` - the Android app, not a card
- `ax210` - an AX210 card (2.4, 5 and 6 GHz) on `wlp2s0`
- `ax56` - an AX56 USB dongle (2.4 and 5 GHz), named `wlx` + its address
- `intel` - an older card on `wlp7s0`, 2.4 GHz only
- `liteon` - a card with a Lite-On address on `wlp2s0` (2.4 and 5 GHz, HE)
- `wifi7-ap` - a WiFi 7 access point, recorded from the `ax210` card
- `wifi7-router` - a WiFi 7 home router, recorded from the `ax210` card
- `wifi7-client` - a WiFi 7 card on `wifi7`, connected over three links

`paired` marks the set taken on the `ax210` and `ax56` cards at one moment,
both of them associated.

## The files

- `android-snapshot-synthetic-v1.json` - a snapshot bundle in the form the Android app writes, not `iw` output; every name, address and time in it is invented. Four single scan records under `scans`
- `ax210-ax56-iw-dev-dongle-connected.txt` - `iw dev`, recorded, ax210 + ax56, iw 6.17; the dongle associated, the AX210 not, with a P2P-device entry
- `ax210-ax56-iw-dev-dongle-idle.txt` - `iw dev`, recorded, ax210 + ax56, iw 6.17; the AX210 associated, the dongle not, with a P2P-device entry
- `ax210-ax56-iw-dev-paired.txt` - `iw dev`, recorded, ax210 + ax56 (paired), iw 6.17; both associated, with a P2P-device entry
- `ax210-ax56-iw-phy-paired.txt` - `iw phy`, recorded, ax210 + ax56 (paired), iw 6.17; phy1 the dongle (2.4/5 GHz), phy0 the AX210 (2.4/5/6 GHz)
- `ax210-ax56-sysfs-net-dongle-idle.txt` - operstate, flags and carrier from /sys/class/net, recorded, ax210 + ax56, with `ax210-ax56-iw-dev-dongle-idle.txt`
- `ax210-link-paired.txt` - `iw link`, recorded, ax210 (paired), iw 6.17; 6 GHz, HE
- `ax210-scan-2.4-5ghz.txt` - `iw scan`, recorded, ax210, iw 6.17; 10 BSS on 2.4 and 5 GHz, with "last seen [boottime]" lines
- `ax210-scan-paired.txt` - `iw scan`, recorded, ax210 (paired), iw 6.17; 8 BSS
- `ax210-station-dump-paired.txt` - `iw station dump`, recorded, ax210 (paired), iw 6.17
- `ax210-station-dump.txt` - `iw station dump`, recorded, ax210, iw 6.17
- `ax56-link-he-5ghz.txt` - `iw link`, recorded, ax56, iw 6.17; 5 GHz, HE
- `ax56-link-paired.txt` - `iw link`, recorded, ax56 (paired), iw 6.17; 5 GHz, VHT
- `ax56-scan-2.4-5ghz.txt` - `iw scan`, recorded, ax56, iw 5.19; 20 BSS, no boottime lines
- `ax56-scan-null-ssid.txt` - `iw scan`, recorded, ax56, iw 5.19; 15 BSS, one of them a network name padded with null bytes
- `ax56-scan-paired.txt` - `iw scan`, recorded, ax56 (paired), iw 6.17; 16 BSS
- `ax56-scan-wpa3.txt` - `iw scan`, recorded, ax56, iw 6.17; 15 BSS, WPA3 among them
- `ax56-station-dump-paired.txt` - `iw station dump`, recorded, ax56 (paired), iw 6.17
- `intel-ax56-iw-dev.txt` - `iw dev`, recorded, intel + ax56, iw 5.19; the intel card associated, the dongle not
- `intel-link-legacy-tx.txt` - `iw link`, recorded, intel, iw 5.19; an MCS receive rate and a legacy 1 MBit/s transmit rate
- `intel-link-mcs-both.txt` - `iw link`, recorded, intel, iw 5.19; MCS on both rates, short GI on both
- `intel-link-mcs-no-gi.txt` - `iw link`, recorded, intel, iw 5.19; MCS on both rates, short GI on the transmit rate only
- `intel-scan-2.4ghz.txt` - `iw scan`, recorded, intel, iw 5.19; 5 BSS, one with an empty network name
- `intel-scan-single-band.txt` - `iw scan`, recorded, intel, iw 5.19; 2 BSS
- `iw-dev-one-card.txt` - `iw dev`, written by hand; one card, not associated
- `iw-dev-two-cards-both-connected.txt` - `iw dev`, written by hand; intel + ax56, both associated
- `iw-dev-two-cards-none-connected.txt` - `iw dev`, written by hand; intel + ax56, neither associated
- `link-not-connected.txt` - `iw link`, written by hand: "Not connected."
- `liteon-ax56-iw-dev.txt` - `iw dev`, recorded, liteon + ax56, iw 6.17; with a P2P-device entry
- `liteon-ax56-iw-phy.txt` - `iw phy`, recorded, liteon + ax56, iw 6.17; phy1 the dongle, phy0 the liteon card (2.4/5 GHz, no 6 GHz)
- `station-dump-empty.txt` - `iw station dump`, written by hand; empty (no station)
- `station-dump-missing-fields.txt` - `iw station dump`, written by hand; one station with fields left out
- `station-dump-two-stations.txt` - `iw station dump`, written by hand; two stations
- `wifi7-ap-scan-6ghz-single-bss.txt` - `iw scan`, recorded, ax210, iw 6.17; the access point's 6 GHz BSS alone. Its second, co-hosted network is not listed: iw does not decode the Multiple BSSID element
- `wifi7-ap-scan-6ghz-with-neighbours.txt` - `iw scan`, recorded, ax210, iw 6.17; the access point's 6 GHz BSS among 12 others
- `wifi7-ap-scan-all-radios.txt` - `iw scan`, recorded, ax210, iw 6.17; every radio of the access point (2.4 GHz, two 5 GHz, 6 GHz) among ordinary home networks
- `wifi7-client-iw-dev-info-multi-link.txt` - `iw dev <interface> info` of one multi-link connection. It is the form iw printed for a real WiFi 7 connection, given to the project as text; the network name, the interface name, the addresses and the counters are made up. It is not one of the recordings, so `recorded.list` does not name it. The next two files are of the same connection and the same origin
- `wifi7-client-link-three-links.txt` - `iw link`; 2.4, 5 and 6 GHz links, EHT rates. Origin: see `wifi7-client-iw-dev-info-multi-link.txt`
- `wifi7-client-station-dump-multi-link.txt` - `iw station dump`; one station under the address of the whole, no per-link blocks. Origin: see `wifi7-client-iw-dev-info-multi-link.txt`
- `wifi7-router-scan-6ghz-160mhz.txt` - `iw scan`, recorded, ax210, iw 6.17; the router's 6 GHz BSS at 160 MHz
- `wifi7-router-scan-6ghz-20mhz.txt` - `iw scan`, recorded, ax210, iw 6.17; the same BSS at 20 MHz
- `wifi7-router-scan-6ghz-320mhz.txt` - `iw scan`, recorded, ax210, iw 6.17; the same BSS at 320 MHz
- `wifi7-router-scan-6ghz-40mhz.txt` - `iw scan`, recorded, ax210, iw 6.17; the same BSS at 40 MHz
- `wifi7-router-scan-6ghz-80mhz.txt` - `iw scan`, recorded, ax210, iw 6.17; the same BSS at 80 MHz

## In glimta/core/scanner/mock_fixtures/

The mock's defaults, as package data. Their notes name files of this directory as
their sources.

- `ax56-link-ht-2.4ghz.txt` - `iw link`, recorded, ax56, iw 6.17; 2.4 GHz, HT; the mock's default link
- `ax56-scan-2.4-5ghz-boottime.txt` - `iw scan`, written by hand: `ax56-scan-2.4-5ghz.txt` with one invented "last seen [boottime]" line per BSS (the file's header says how); the mock's default scan
- `ax56-station-dump.txt` - `iw station dump`, written by hand: `ax210-station-dump.txt` with the header moved to the dongle; the mock's default station dump
- `intel-ax56-iw-dev-dongle-connected.txt` - `iw dev`, written by hand: `intel-ax56-iw-dev.txt` with the association moved to the dongle; the mock's default `iw dev`
- `intel-ax56-iw-phy.txt` - `iw phy`, recorded, intel + ax56, iw 5.19; phy2 the dongle (2.4/5 GHz), phy0 the intel card (2.4 GHz); the mock's default `iw phy`
