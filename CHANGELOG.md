# Changelog

## [0.1.5] - 2026-12-24

### Security

- CSV export and CSV recording: text that starts with =, +, -, @, a tab or a line break is
  written with an apostrophe (') in front, so that a spreadsheet program does not read it as a
  formula. Numbers are written as before. If you read these files with a program of your own,
  expect the apostrophe in such cells.

## [0.1.4] - 2026-12-24

### Changed

- Glimta reads scan results from the kernel directly instead of from the text
  that iw prints. Where that is not possible it reads the text as before. What
  a scan shows and saves changes only in these rare cases:
  - The width and the centre frequency are unknown when the network's own
    elements about them are cut short or contradict each other.
  - A signal that is not a whole number of dBm is shown; it was left out.
  - Channel 2 of the 6 GHz band has its centre at 5935 MHz, not 5960 MHz.
  - With a connection over several links, every network it uses is marked as
    connected; before, none was.

## [0.1.3] - 2026-12-23

### Security

- A scan result or a stored scan that carried a number far outside any real
  range could make the scan page stop responding or use a very large amount of
  memory. Such numbers are now read as unknown.
- A network name containing raw control or text-direction characters was
  printed unchanged in the terminal table. Glimta now reads such a name in its
  escaped form, so new scans show it escaped everywhere. Scans saved by an
  earlier version keep the name as it was stored.

### Fixed

- A manual scan made while an automatic scan session keeps anonymised copies
  no longer leaves a broken row in the History list.

## [0.1.2] - 2026-12-15

### Fixed

- On newer kernels, some Intel WiFi cards no longer report the network name in
  `iw dev`, and Glimta took such a card for not connected. With a second, idle
  card in the machine, the connection panel showed "No interface is connected"
  and walk tests would not start; the card list, the automatic scan note and
  the AI analysis also said the card was not connected. Glimta now reads the
  network name from `iw dev <card> link` when a card is on a channel but
  reports no name.

## [0.1.1] - 2026-12-05

### Fixed

- Debian: Glimta could not find iw, because Debian keeps it in /usr/sbin, which
  is not on a normal user's PATH. The interface list and the connection panel
  stayed empty. Glimta now looks in the usual places itself.
- The glimta-desktop package did not declare that it needs Python.

### Added

- AppStream metadata, so software centres can show Glimta's description, icon
  and screenshots.

### Packaging

- The RPM spec takes its build requirements from pyproject.toml, so it also
  builds on Enterprise Linux 10.

## [0.1.0] - 2026-11-16

The first public release.

### Scanning

- Scans the networks around the computer with `iw` and shows band, channel,
  width, signal, security, WiFi generation, vendor and BSS load. A value `iw`
  does not report is shown as unknown, never guessed.
- 2.4, 5 and 6 GHz, including 320 MHz WiFi 7 networks.
- Network names with letters beyond plain ASCII (å, ä, ö, ç, ğ, emoji) are
  shown as they are, not as the escape codes `iw` prints.
- Works with several adapters: you choose which one scans, and Glimta shows
  which bands each one can hear.
- Scans run through a small helper that polkit authorises; the program itself
  never runs as root. Scanning can be authorised permanently for one account,
  from the page or with `glimta-scan-authorize`.
- `glimta-scan` prints a scan as a table or as JSON, and its exit codes tell a
  retry, an unanswered password prompt and a setup problem apart.

### Live

- A spectrum chart per band that draws each network across the frequencies it
  actually occupies, on a fixed signal axis so two scans can be compared.
- The connected network's signal over the last 60 seconds, with its bitrates
  and channel. Gaps and disconnects are drawn as gaps.
- Tables of networks and access points, with a band filter.

### Auto-scan and History

- Auto-scan records up to 24 scans from one spot, every 30 seconds up to every
  hour, and saves them as a session.
- History plays sessions back (play, pause, slider) and opens single scans.
- A Glimta JSON scan file can be imported, or opened once without keeping it.

### Snapshots and walk-tests

- Sites and areas. A snapshot takes eleven scans in a row and merges them into
  one table for that place, with the average and the range of each signal.
- A walk-test records the connection while you carry the computer from area to
  area: signal, bitrate, retries per minute, drops and roams, and optionally a
  scan of the surroundings at the end of each area.

### Export

- JSON (the complete record) and CSV from the Live page. Sessions and snapshots
  can be saved as JSON, CSV and anonymised JSON.
- The anonymised JSON is meant for sharing: no network names, no addresses, no
  interface names and no timestamps from your machine.

### Desktop window

- `glimta-desktop` shows the same interface in a GTK 4 window. It is a separate
  package, so a machine without a desktop does not need GTK.

### Languages

- English, Turkish, Swedish and German, from `--lang` or the system locale.
  The menu entries and the polkit password prompts are translated too.

### Hedy (AI Edition)

- Ask about your WiFi and attach a scan, an auto-scan session, a snapshot or a
  walk-test. Hedy can ask for a new measurement or a recorded one; nothing is
  measured or attached until you approve it.
- "Show what would be sent" shows the exact request before you send it.
  Conversations are kept on your computer.
- Attached records are anonymised: network names, site and area names and
  hardware addresses become placeholders, in the question too when you type
  them exactly as saved.
- The Licence page: activate up to three computers, see your remaining credit
  and daily requests, manage the subscription.

### Known limitations

- Swedish and German show decimals with a point (-64.7), not a comma.
- A network name that is not valid UTF-8, or that contains control
  characters, is shown the way `iw` prints it, with `\xNN` escapes.
- An open network's security is shown as "Open" in every language.
- The terms, privacy policy and refund policy on glimta.app are in English
  only.
- `--mock` is only available from a source checkout; the packages do not
  include the demo recordings.
- If the menu entry is clicked twice in quick succession, the second start can
  briefly report that the port is in use before it hands over to the first.
- When Hedy answers in a different language from the one on your screen, a
  screen name may occasionally appear in English spelling.
- In a Hedy question, only names Glimta knows are replaced: network names from
  the attached records, and your saved site and area names, written exactly as
  saved. Other network names, other spellings ("kitchen" for "Kitchen"), a
  name with an ending attached, people's names and site descriptions are sent
  as you typed them.
- An area named like a common word (for example "Open") also turns that word
  into a placeholder when it appears in a question.
- History has no delete yet. An auto-scan is always 24 scans long. Only one of
  auto-scan, snapshot, walk-test or a Hedy measurement can run at a time.
- Not in this version: speed tests, floor plans and heat maps, connecting to
  networks or changing their settings, lists of connected devices, scheduled
  scans and alerts.
- On an Intel AX210 we measured that every second scan in a row refreshes only
  a few of the listed networks, although the card scans every channel. A
  single Rescan after a pause can therefore show far fewer networks than the
  next one. Glimta does not mark such entries yet; scan again to get the full
  list.
