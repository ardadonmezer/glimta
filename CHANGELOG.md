# Changelog

## [0.2.1] - 2027-01-01

### In short

- A recorded session, a snapshot or a walk test can be downloaded as one file, a package.
- A package opens on the History page: look at it once, or keep its records in the list "Imported", where each can be removed again.
- Imported records of packages stay out of an area's result and out of the AI analysis.
- The desktop window asks before it ends a walk test or a snapshot.
- The AI analysis is told how old a scan is.
- A walk test shows when a WiFi 7 connection goes on over other links, and does not count that as a reconnect.
- "Last heard" is empty for a scan file from a phone that only gives the time it handed the list over.
- Live keeps the card you picked while it is missing, and says when a connection could not be read.
- Records and settings are kept for your user account only. Glimta is hardened in other places too; the update is recommended to everyone.
- When you upgrade, your records, settings and licence stay. Restart Glimta if it was running.
- If you go back to 0.2.0, what 0.2.1 saved still opens there, except the imported records of packages; they show again in 0.2.1.

### Added

- A package opens on the History page, through the same box as a scan file: one
  made by Glimta, or the single file a phone writes. "View once" shows it
  without saving anything; "Import" keeps each session, snapshot and walk test in
  it as a record of its own, in a list called "Imported". The same record is not
  kept twice. What could not be read is left out and named. An imported snapshot
  belongs to no area here and is in no area's result, and nothing of a package
  can be attached to an AI analysis. A masked package can be looked at, not
  imported.
- At most 500 records of packages are kept, and at most 2 GB of them. An import
  that would pass either writes nothing and says that there is no room; the
  same package can still be looked at.
- An imported record of a package can be removed again, from the list in
  History or on its own page, after a question. The package file is not
  touched. Recordings made on this computer and imported scan files have no
  such button.
- "Download package": a recorded session, or one snapshot of an area, as one
  file with all its scans, for another program to read. The link is on the
  session's page in History and in the table of an area's snapshots, also
  beside a finished snapshot that the area's report leaves out. The file
  holds real network names, addresses and place names, and the page says so
  beside the link. A record that is still being written has no package yet.
- "Download package" on a walk test: all its areas with their samples and
  closing scans, as one file. Such a package opens on the History page like the
  others, once or imported, with the signal along the walk, the areas and how it
  ended. An imported walk test is shown on its own: it joins no site and no
  comparison, and cannot be attached to an AI analysis.
- A walk test shows when a WiFi 7 connection goes on over another set of links:
  "link change", with both sets, in the event list and on the charts. It is
  counted by itself. Until now it counted as a reconnect, or was not shown.
- Where the card keeps a retry counter of its own, Live shows it as "Card
  retries" and a walk test as "Card retries / min". It counts everything the
  card sends on the band, not this connection alone. No card gives one on
  Linux.
- A value that was worked out from the link rate has the sign ≈ before it:
  MCS, streams and channel width in Live, and the MCS range of a walk test. On
  Linux the system reports these values and nothing changes.
- The data sent for an analysis says how old a scan is: `age_s` for each
  network, and the verdict that decides the warning on the page
  (`scan_freshness`). A session, a snapshot and what is around a walk test's
  area say how many of their scans were old.
- The desktop window asks before it ends a walk test or a snapshot, as it did
  for an auto-scan, and says what is not kept. A window connected to a server
  that something else started offers to leave the measurement running.
- For developers: with `GLIMTA_REQUIRE_OWN_DIRS` set, no Glimta program starts
  unless its data and settings folders were given for that start. Without it
  nothing changes.
- For packagers: a scanner can set `activity_listener` and is told when an
  auto-scan, a snapshot or a walk test begins and ends.
- For packagers: a scanner can say of a card in its list that the connection
  could not be read (`link_unread`) or that the radio is off (`radio_off`), and
  of its scan route that a reason is only remembered (`remembered`).
- For packagers: the application icon as a drawing is a file of the installed
  package, `glimta/web/static/app-icon.svg`: two filled paths, nothing else.
- For packagers: `glimta.web.serve.open_server()` gives the server to a program
  that has it in its own process: start it, wait until it answers, stop it.

### Changed

- "Last heard" is empty for an imported or opened scan whose times are those
  of the moment the phone handed its list over, and not of the hearing. Until
  now such a scan showed them as ages. Scans made on this computer are as they
  were.
- The choice of card in the page's header is narrower. A longer line ends in an
  ellipsis (in the desktop window it is cut without one); the whole line is in
  its title. Where the header does not fit one row it has
  the same two at every width: the menu above, the status, the card and
  "Rescan" below.
- Where the system blocks scans because location access is off, a press on
  "Rescan" is seen although the answer is the same, and the warning goes by
  itself when the connection can be read again. Nothing changes on Linux.
- Live keeps the card you picked while it is missing from the system's list,
  says so, and returns to it when it is back. A picked card that lost its
  connection stays on screen too; until now Live went to another card.
- Live and `glimta-scan --link` show the frame count of RX and TX total when
  the bytes are not known.
- A card whose connection could not be read is listed as "could not be read",
  not as "not connected", and Live says so instead of taking it for an idle
  adapter.
- When a scan is refused for a reason that is only remembered, the approval of
  a measurement for the AI analysis tries once before it refuses.
- Log lines at WARNING and above say what was wrong and where, and quote no
  network name, address or file path. INFO and DEBUG lines are as they were.
- With several cards, none known to be connected and one whose connection could
  not be read, `glimta-scan --link` says so and ends with exit code 2; until now
  it said "not connected".
- Four error messages name Glimta's log, not a server log, and the field for
  the device name suggests "Name for this computer" on every system.
- The data sent for an analysis has the new values: the event `link_change`,
  the card's retry counter and the mark of worked out values. `rules_version`
  is 6.
- In the desktop window, "Open in web browser" is the last item of the footer
  row instead of a line of its own below it.
- The Turkish text for a run that ended with an error reads better.
- The server answers before the system has listed its wireless cards. The line
  "Scans go through" follows the address when the list takes long.
- While that list takes long, "Rescan" says that it waits for the list of
  wireless cards; until now it said "Scanning...".
- A scan file that is only looked at opens when an optional text in it is far
  too long: that field reads as unknown. A file that is kept is still refused.
- When the list of cards is refused, what the server says about scans names the
  known reason (`blocked_by`) instead of a general failure.
- Where the system's location access is off, Live and a walk test say so
  instead of "could not be read". Nothing changes on Linux, which has no such
  setting for scans.
- For packagers: the texts of a page that asks for location access are in all
  four languages (`windows.location_*`). Nothing in the Linux packages shows
  them.
- For packagers: the texts for a window that cannot start, is already running
  or is not ready in time are in all four languages (`notify.window_*`).
  Nothing in the Linux packages shows them.

### Fixed

- The desktop window saves a second download of the same name beside the first,
  as "name (1)". Until now it saved nothing, and the first file was gone.
- `glimta-desktop --host` reaches the server it starts; until now the server
  listened on 127.0.0.1 whatever was asked. The window opens with an IPv6
  address, and on this computer when the server listens on every interface.
- The line "Scans go through" is not printed at start when the scanner names no
  route; it said "None".
- A scan file whose text cannot be written back is refused at import, and a
  record that cannot be read is listed as broken without stopping the list.
- An AI analysis is made whatever the networks around are called.
- A walk test's sample line that is not a sample is skipped.
- A walk test shows a change of links also where the system does not give the
  address of every link, when their number or their bands differ. On Linux
  every address is known and nothing changes.
- The data sent for an analysis names every link of a WiFi 7 connection that the
  scan marks as connected, also when the system gives the address of only some.
- Where a scan has more than one entry for the connected access point, the
  entry of the connection is used. Where it is not known which one that is, the
  access point is said to be not known.
- A card connected to a network that hides its name is listed as "connected",
  not as "not connected".
- In the desktop window, "Open in web browser" and the note that closing the
  window ends an auto-scan stay when you go from Live to another page.
- Glimta starts without standard output and standard error, and a warning no
  longer goes to standard output when only standard error is missing.
- The address printed at start is the one the server answers at, also with
  `--port 0` and with an IPv6 address.

### Security

- Recordings, snapshots, walk tests and settings are kept for your user account
  only. Those that exist are brought in line when Glimta starts.
- When another website opened the page, Live says so and waits for "Rescan".
- Glimta's page does not open inside a page of another site.
- Limits apply to scan files that are opened, to requests to the local server
  and to calls to the Glimta server. They are far above normal use. Records that
  are stored already open as before. A description can have 1000 characters.
- The source of an answer is a link where its address is https, or on this
  computer.
- The local server has no interactive API documentation any more.
- What an analysis is told about where a scan file comes from, and about a
  device's maker, has a fixed form.
- The two helpers that run with administrator rights are hardened.

### For programs that read the files

- No file format number has changed.
- In `session-meta.json`, a skipped turn can have a `code`: `scan_failed` or
  `scan_in_progress`.
- In `samples.jsonl` of a walk test, a sample of a multi-link connection has
  `link_freqs_mhz`, the frequency of each link. Where the card keeps a retry
  counter of its own, `retry_counter` and `retry_counter_basis` hold it; no card
  does on Linux.
- Imported records of packages are in `scans/imported`, a folder for each, named
  `package-` and an identifier.

### Going back to 0.2.0

- 0.2.0 opens the scans, sessions, snapshots, walk tests and conversations that
  0.2.1 saved.
- 0.2.0 does not show imported records of packages. The files stay where they
  are, and 0.2.1 shows them again.

## [0.2.0] - 2026-12-27

### In short

- Where NetworkManager manages the WiFi card, scanning no longer asks for a password.
- Every network shows how long ago it was last heard; an entry older than 15 seconds is marked "old".
- A WiFi 7 connection over several links is shown with its links and counts as one connection.
- Hidden networks, networks that sent no name and names that are not valid UTF-8 are told apart.
- A walk test does not count a connection lost during a scan as a drop, and shows moments without a signal value.
- Snapshots try again when the card does not answer, and their AI analysis counts every access point heard.
- Error messages say what happened: the card is gone, a permission is missing, the results could not be read.
- When you upgrade, your records, settings and licence stay as they are. Restart Glimta if it was running.
- If you read the files with your own programs: the CSV has one more column, and some JSON values are new or null.
- If you go back to 0.1.5, files saved by 0.2.0 still open there, but some names and links are not shown.

### Changed

- Where NetworkManager manages the WiFi card, scans go through it and ask for
  no password. Elsewhere Glimta uses its polkit helper as before, and
  glimta-scan says on stderr that the scan did not go through NetworkManager.
- `glimta-scan` also ends with exit code 5 when NetworkManager accepted a scan
  and did not finish it in time. Until now 5 meant an unanswered password
  prompt.
- The offers to authorise scanning permanently appear only when a scan would
  ask for a password.
- Whether that offer appears is decided for the card that is selected. With two
  cards it can differ from one to the other.
- The source of mock data names the recording's file, not its full path, on
  the page, in exports and in saved records.
- The spectrum panels show the number of every channel with a network on
  it, on all three bands. Numbers that don't fit side by side move down a
  line.
- `glimta-scan` says on stderr when the results of a scan could not be read
  from the kernel and were read from the text that iw prints.
- A scan file opens even when a field of a network has a value of the wrong
  type; that field is unknown. Until now such a file was refused, or the
  value was shown as it stood. In most fields with a fixed list of words, a
  word that is not on the list is unknown too.
- A scan file that contradicts itself - it says that a field does not apply
  and also gives it a value - is refused. So is one in which a network's
  BSSID is not an address. A value that could not be read does not count as
  one here. The page names the field or fields, in its own language.
- A new site or area named after a Windows device, such as "NUL", gets a
  folder name with a number after it ("nul-2").
- `glimta-scan-authorize` says that only a scan that goes through pkexec asks
  for a password.
- With `--scan-via direct`, the data sent with an AI analysis says that no
  authorisation is needed, instead of leaving it unknown.
- A scan that fails says what happened: the card is gone, the permission is
  missing, or the results could not be read. No error shows the name of an
  error class any more.
- When a scan takes too long, the page says that it had not finished, not that
  it was stopped.
- When the list of networks kept changing while it was read, auto-scan and
  snapshots try again. Auto-scan skips a turn that still fails, instead of
  stopping, and its panel says so. `glimta-scan` then ends with exit code 4,
  as for a busy radio. Results that could not be read at all still stop
  auto-scan; the panel has a sentence for that too.
- When the connection cannot be read, the Connected network panel and
  `glimta-scan --link` say that, not that a scan failed.
- The tooltip of a network without a manufacturer says why there is none: its
  OUI is not in Glimta's copy of the IEEE registry, or the opened file does
  not say who made the access point.
- The width and the WiFi generation in a scan file from the Android app have
  a tooltip that says where they come from.
- The CSV has a new last column, `age_s`. The first 25 columns are as they
  were; a program that expects exactly 25 columns must be adjusted.
- A wireless card whose name is built from its hardware address ("wlx" and
  twelve digits) is called "card 1", "card 2" and so on in every scan file,
  export and record, in `interface` and `source`, and in the output of
  `--json`. The page still shows the card's own name. The number stays with
  the card until Glimta is closed; it can be another one the next time. Files
  saved earlier are not changed. `glimta-scan --list-interfaces` still prints
  the card's own name, because that is what `--interface` takes.
- An AI analysis of a saved scan, session, snapshot or walk test that names
  its card this way says which card of this computer it was only while the
  Glimta that saved the file is still running and the file has not changed.
  Otherwise it is sent without the card. The same goes for the result of a
  series of scans that the AI analysis asked for, if Glimta was restarted
  before the result was sent.
- Two or more access point entries that are links of one WiFi 7 multi-link
  connection count as one connection in the data sent with an AI analysis.
  Until now a session with such a connection was sent as "not connected", and
  another link of the same connection could be offered as a better network.
- With a WiFi 7 multi-link connection, the Connected network panel and
  `glimta-scan --link` list the links, each with its band, channel and BSSID,
  and show the address of the whole connection as "Multi-link address". Until
  now that address was shown as the BSSID. With two or more links, BSSID, band,
  channel and frequency show "-", because the system does not say which link
  the signal and the rates belong to; a note on the panel says so. With one
  link, everything is that link's.
- A walk test follows a multi-link connection as one connection: a change of
  its links is not a roam, and its own links are not reported as better access
  points the card did not move to. Its links are named on the page in place of
  one access point.
- The data sent with an AI analysis names the links of a multi-link connection
  as its access points, in `connected_aps`, `from_aps` and `to_aps`, and no
  longer names an access point that does not exist. A rule that needs to know
  the link in use says that it is unknown. `rules_version` is 5.
- In the data sent with an AI analysis, a network whose name is not known is
  marked `unnamed` on its own entry, the networks around a walk test say
  whether they are `hidden`, and a reconnect or a quick return over several
  links lists them in `aps`. The drops of a walk test area without a single
  sample are null, not 0.
- An AI analysis of a snapshot counts every access point that any of its scans
  listed. Until now its list of networks and its findings were those of the
  last scan alone, so one snapshot could give two counts. The signal is the
  average over the scans that heard the access point. `findings_basis` in the
  data sent is `all_scans`, or `last_scan` where that cannot be computed.
- A snapshot, and a walk test's closing snapshot, tries again when the card
  did not answer a scan, as it does for a busy radio or a timeout.
- A counter that the card never gave shows "-" in the report of a walk test:
  retries, failures and lost beacons, each on its own. Until now the report
  said 0. In an area without a single sample, drops and roams show "-" too.
- When a scan fails because WiFi is off, the message speaks of the card, not
  of the computer: with two cards, the other one can be on. So does the
  message when a measurement for an AI analysis is approved with a card
  selected.
- For programs that read `glimta-scan --link --json`: a multi-link connection
  has the new keys `mld_address` and `links` (`link_id`, `bssid`, `freq_mhz`),
  and with two or more links `bssid`, `freq_mhz`, `band` and `channel` are
  null. `link_id` is null when the system gives none.
- For programs that read the files of a walk test or a snapshot: with a
  multi-link connection, a line of `samples.jsonl`, a connection segment in
  `area-meta.json`, and `connection_start` and `connection_end` in
  `snapshot-meta.json` have the new keys `mld_address` and `link_bssids`, and
  `bssid` is null with two or more links. Any other connection has no such key,
  and files saved earlier are read as before and are not changed.
- When a scan cannot say which network is the connected one, the data sent
  with an AI analysis says that this is unknown, not that there was no
  connection. When the text that iw prints marks two networks as connected,
  those two have no `associated` key in a JSON file, which means unknown;
  until now it was false.
- On the Live page, a moment when the card was connected but gave no signal
  value is a break in the line without a red mark. It no longer counts as an
  outage, and a note under the chart says what the break can be.
- The report of a walk test shows such a moment the same way, with a tooltip
  of its own and a line that says how many samples had no signal value. The
  share of the time below -80 dBm is taken of the time that has a signal
  value.
- A connection that is lost while its card scans during a walk test, for
  example after Rescan, is not counted as a drop, because the scan itself can
  be the cause. A scan on another card changes nothing.
- For programs that read `samples.jsonl` of a walk test: a sample taken while
  its card was scanning has the new key `during_scan`, always true. Every
  other sample has no such key, and no sample is left out.
- A network name that is not valid UTF-8 is written in JSON files as `ssid`
  null, with its bytes in the new field `ssid_hex`. The page, the table and
  the CSV show the name as before.
- A network that sends no name element at all is not called hidden any more:
  `hidden` is false and the name is unknown. The table of a snapshot area and
  a session's card on the AI analysis page do not call it hidden either.
- The pages of a walk test show the address, or "-", for a network that sent no
  name and is not hidden. In a walk test recorded with an earlier version the
  network of the connection has no word for hidden either, because the file
  does not say which it was.
- In an answer on the AI analysis page such a network is called "network
  without a name", also one that is known only from the surroundings of a walk
  test or only from the connection of a snapshot. In a conversation started
  with an earlier version, one of the last two kinds can still be called a
  hidden network.
- The data sent with an AI analysis says that the connected network has no name,
  not that it hides it, unless it is hidden, and counts the networks without a
  name apart from the hidden ones.
- For programs that read `samples.jsonl` of a walk test, or `connection_start`
  and `connection_end` in the `snapshot-meta.json` of a snapshot: where the
  connected network had no name, the new key `hidden` says whether it was a
  hidden one. Where the name is known, or nothing said it, there is no such key.
- When the data a network sent was cut short, what follows only from a
  missing part is unknown: "no encryption", an old WiFi generation, a width of
  20 MHz. In a JSON file such a field is null or left out. What was received
  is still shown and written.
- In the networks table, an unknown WiFi generation or security has a tooltip
  that says so when the network's data arrived incomplete. The unknown name
  of a network that sent none has a tooltip too, also in the vendor table. A
  scan opened from a file does not have them, because the file does not say
  it.
- On the AI analysis page and in the sources of a snapshot area, a card called
  "card 1" has a tooltip that says what this name is.
- Under the chart of a walk test, on the area screen and in the site report, a
  note says what a gap in the line without a mark is.
- The charts of a walk test break their line where no sample was taken for more
  than 5 seconds, as the Live chart does. The note under the chart appears for
  such a gap too.
- The card of a walk test on the AI analysis page has the same note under its
  chart.
- The report of a walk test says how many samples were taken while its card
  was scanning, and how often the connection was lost during a scan without being
  counted as a drop.
- On the Live page, when no moment of the window has a signal value and the
  card was not connected for part of it, a sentence says so instead of an
  empty chart.
- The chart on the Live page can also mark a scan that only the scanner tells
  of. On Linux every scan Glimta makes was marked before, so nothing looks
  different there.
- The addresses in a scan file are read in lower case, whichever way the file
  writes them.
- The opening animation plays once more after the update, as it does for every
  new version.

### Added

- `glimta --version` and `glimta-scan --version` print the installed version.
- A package repository for Debian, Ubuntu and Fedora. Glimta installed from it is
  updated together with the rest of the system.
- `--scan-via auto`, the new default, and `--scan-via nm`.
- Every network in a scan has `age_s`: how many seconds before the scan was
  read it was last heard.
- The networks table has a "Last heard" column with that age, on the Live page,
  in a scan opened from History and in a scan on the AI analysis page. A
  network last heard more than 15 seconds before the scan was read is marked
  "old", unless it is the connected one.
- When most of the networks in a scan were last heard that long ago, the page
  and `glimta-scan` say so: the card may not have scanned.
- The table that `glimta-scan` prints ends with a "Last heard" column.
- An imported scan that names no manufacturers, such as one from the Android
  app, gets them from the network addresses, the way a scan made here does.
  Where only some networks have no manufacturer entry, those get theirs too.
- A saved scan keeps the multi-link address and the link number that a WiFi 7
  access point sends (`mld_address`, `mlo_link_id`). `mlo_link_id` is null
  when the address was read and the link number was not. When the address could
  not be read, neither field is written.
- A JSON scan file says which fields do not apply to a network
  (`not_applicable_fields`), such as a second centre frequency at a width other
  than 80+80 MHz, and which fields nothing in the scan could give
  (`not_available_fields`). A field named in a list has no key of its own, so
  most networks no longer have `center_freq2_mhz`; until now it was null there.
  A file has a list only when there is something to name.

### Fixed

- An auto-scan or a snapshot no longer starts when Glimta cannot tell which
  WiFi card to scan with; the page says that no wireless interface was found.
- A walk test no longer shows a negative total when a counter of the card
  starts again during one connection; that step is left out.
- During a long scan the button no longer says that an authorisation prompt
  may be waiting when the scan does not ask for a password.
- The Connected network panel shows "-" for a connection without a BSSID, not
  "null".
- The summary of a walk test area shows "-" for retries, failures and lost
  beacons when nothing could be counted, not +0.
- A scan route reason Glimta does not know is now shown in a neutral
  sentence with the reason in it, not as "NetworkManager refused the scan
  request".
- Sites and areas created in the same second are always listed in the same
  order.
- A WiFi 7 card with a multi-link connection is no longer taken for not
  connected when `iw dev` gives no network name for it.
- `--mock` works from an installed package: the demo recordings now ship with
  it.
- A walk test no longer ends as "interface lost" when `iw` answers
  "No such device or address". Only "No such device" means the card is gone;
  the other error now ends the test as a failed scan.

### For programs that read the files

- The CSV has 26 columns. The new one, `age_s`, is the last.
- In the output of `--json` and in every JSON file, a card whose name is built
  from its hardware address is "card 1", "card 2" and so on, in `interface` and
  `source`.
- With two or more links in a multi-link connection, `bssid`, `freq_mhz`, `band`
  and `channel` of `glimta-scan --link --json` are null; read `links` instead.
- A field that does not apply, or that nothing in the scan could give, has no
  key of its own; its name is in `not_applicable_fields` or
  `not_available_fields`.

### Going back to 0.1.5

- No file format number has changed. 0.1.5 opens the scans, sessions, snapshots,
  walk tests and conversations that 0.2.0 saved, and the licence stays active.
- 0.1.5 does not show what it does not know: how old an entry is, a name that is
  not valid UTF-8, and the links and the network of a multi-link connection in
  a walk test. The files are not changed by that; 0.2.0 shows it again.

## [0.1.5] - 2026-12-24

### Security

- CSV export and CSV recording: text that starts with =, +, -, @, a tab or a line break is
  written with an apostrophe (') in front, so that a spreadsheet program does not read it as a
  formula. Numbers are written as before. If you read these files with a program of your own,
  expect the apostrophe in such cells.

## [0.1.4] - 2026-12-24

### Security

- This release closes a way for a nearby transmitter to make Glimta show a
  network that is not there, or show a network as connected. Update from 0.1.3
  or earlier.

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
