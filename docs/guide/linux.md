# Glimta for Linux 0.2.1 - guide for Hedy

This lists what Glimta can do and how; what is not listed is not in the app.

Glimta opens as a page in the web browser. The top bar has the edition badge ("Community Edition" or "AI Edition (Hedy)") and the pages "Live", "History", "Snapshots", "Walk-test" and "AI analysis". Only "AI analysis" needs a licence. Auto-scan, a snapshot, a walk-test and a measurement for Hedy run one at a time; the page says which.

## Live page

- For: one scan of the networks around, now.
- Start: Glimta opens here and scans. "Rescan" (top right) scans again.
- Result: "Connected network" (SSID, BSSID, channel, signal, bitrates, a "Signal, last 60 seconds" chart); a spectrum chart per band (2.4, 5, 6 GHz); the "Networks" table (band, channel, width, signal, security, generation, vendor and more); the "Access points" table. The "Band:" buttons filter them.
- From 0.2.0, "Last heard" in that table is how long before the scan a network was heard; "old" marks more than 15 seconds. If most are old, the card may not have scanned: "Rescan".
- From 0.2.0, a WiFi 7 multi-link connection shows its "Links" and a "Multi-link address"; with two or more links, BSSID and channel are "-": the system does not say which link the signal is from.
- "hidden" as a name: the network hides it. From 0.2.0, "-": it sent none.
- "Show what would be sent" shows this scan anonymised. It sends nothing.
- Limit: a "Rescan" is not kept in "History" unless auto-scan is running. To keep it, download it.

## Auto-scan (on the Live page)

- For: scans from one spot over time.
- Start: "Live" > "Auto-scan" > "Every" > "30 seconds", "1 min", "5 min", "10 min", "30 min" or "60 min" > "Save as" > "Start auto-scan".
- While it runs: "Auto-scan: n/24", the time to the next scan, and "Stop".
- Length: at most 24 scans, then it ends (12 minutes at "30 seconds", a day at "60 min").
- Result: a session in "History" under "Auto-scan sessions".
- Limits: keep the computer where it is. Closing the browser tab does not stop it. A failed scan is skipped; after several in a row the session stops, and the panel says why.

## History page

- For: recorded scans, in the lists "Auto-scan sessions", "Single scans" and, from 0.2.1, "Imported" (records from packages); "Open" on a row.
- Result: the charts and tables of "Live". A session has "Play" / "Pause" and a slider through its scans.
- Files: "Choose file..." (a Glimta JSON scan file, or from 0.2.1 a package) > "View once" shows it without saving; "Import" keeps a copy: a scan under "Single scans", a package's records under "Imported".
- From 0.2.1, a package is one file with all scans of a session or a snapshot. "Download package" is on a session's page here and at each snapshot in an area's "Sources". It holds real names and addresses.
- Records from packages never join an area's result or go to Hedy.
- Limit: only records in the list "Imported" can be deleted: "Remove".

## Snapshots page

- For: a fuller list for one place. A snapshot is 11 scans in a row (1 warm-up, 10 measurements) merged into one table.
- Start: "Snapshots" > step 1 "Site" (optional: "New site:" > "Create"; "Save as") > step 2 "Areas of ...": type a name at "New area:" > "Create" > "Take snapshot" in the area's row.
- While it runs: "Turn n of 11" and "Stop", which cancels and deletes that snapshot.
- Result: the area's page with the table (Network, Band, Channel, Mean signal, Min-max), whether the last snapshot added networks, and "Sources". "Take one more snapshot from this area" adds another. Later: "Details" in the area's row. "Delete" removes the area and its snapshots.

## Walk-test page

- For: recording the connection while walking through the areas of a site.
- Start: "Walk-test" > "Start a walk-test" > 1/3 "Site": pick or create one > "Next" > 2/3 "Areas": tap the areas in walking order, or create them > "Next" > 3/3 "Settings" > "Start walk-test".
- Settings: "Mode" is "Connected network only" or "Connected network + surroundings". With surroundings, "End each area with" "A single scan" or "A snapshot (11 scans)", which is also saved to the area's snapshots. "Auto-finish each area after" "5 min" to "60 min" ("20 min" is preset).
- While it runs: walk slowly, press "Done with this area", then "Next area: ..." or "Finish test here". "Cancel test" discards the current area; finished areas are kept.
- Result: "Signal across the walk" and the "Areas" table (signal mean, worst, TX rate, retries / min, drops, roams, surroundings). Click a row for the area's detail. Later: "Previous walk-tests" > "Open" or "Delete".
- "Manage sites and areas": rename or delete sites and areas, create a site. Deleting a site deletes its areas, snapshots and walk-tests; the default site cannot be deleted.
- Limit: "Connected network only" shows no surroundings. From 0.2.0, a connection lost during a scan is not counted as a drop.

## AI analysis page

- For: asking Hedy about the user's WiFi. Needs the AI Edition; in the Community Edition the page describes Hedy, says the licence state, offers "Subscribe to AI Edition" and links to the "Licence" page for a key.
- Conversations: "New conversation" starts one. "Conversations" lists earlier ones, kept on this computer; each has "Rename" and "Delete".
- Ask: type in the "Ask about your WiFi..." box > "Send". Shift+Enter is a new line.
- Attach a record: "Attach data" > "Latest scan", "Recorded scan", "Auto-scan session", "Snapshot" or "Walk-test" > pick it in the list ("Latest scan" attaches at once). It shows as "Attached: ..." with "Remove". One record per message.
- "Show what would be sent" shows the exact request. In attached records, network names, site and area names and MAC addresses are replaced by placeholders. In the typed question, the network names of attached records, every saved site and area name and MAC addresses are replaced too, when written exactly as saved; the rest of the typed text, including other names, is sent as written. Channels, signal levels, security types and vendor names are sent.
- Answers: "What the data shows", "What to try", "What isn't known", "Sources:". A record shows as a card with "Show charts" and "Open in its page".
- Measurement requests: a box says "Hedy asks for a new measurement" with the expected time and "Approve" / "Decline". Nothing is measured without "Approve". A single measurement is one scan, about half a minute. A series is several scans at an interval, one hour at most; "Stop measuring" ends it and sends what was collected. No question can be sent while it measures. If the result could not be sent, "Send to Hedy" tries again.
- Record requests: "Hedy asks for a recorded ..." > "Choose a record", or "Decline".
- Limits: the monthly Hedy credit and the daily number of requests, shown under the box. A conversation grown too large continues in a new one.

## Licence page

- Open it: the edition badge, or the footer link ("Upgrade" in the Community Edition, "Licence" in the AI Edition).
- Buying: "Subscribe to AI Edition" opens the checkout in the browser; the key then arrives by email. The button shows while the licence gives no AI and during a trial.
- Activate: under "Activate this computer", paste the key from the email into "Licence key" > "Activate". "Change device name" is optional. The key is not kept on this computer. With a licence that ended, the same field is under "Have a new key?"; a new key replaces this computer's activation.
- When active: the status, "Hedy credit left this month", "Hedy requests today", "Devices in use", "Check now".
- A trial licence shows "Trial — ends <date>" on this page. After the end, "AI analysis" stops and the page says the trial ended; buying gives a new key, and conversations and records stay on this computer.
- "Devices": "Rename", "Remove" (another device), "Deactivate this device". If all devices are in use at activation: "Free this one and activate here".
- "Manage subscription": shown for an active subscription; opens the subscription in the browser.
- "Lost your key?": the email address > "Send the key again".
- Limits: up to three devices. Licence actions need the internet; scanning does not.

## Footer

- The "Licence" page link, the version ("v0.2.1"), "glimta.app".
- "Grant scan authorisation" gives permanent authorisation, "Revoke scan authorisation" takes it back. One shows, or neither when the state is unknown.

## "Scan on:" adapter picker

- In the top bar, only with more than one WiFi adapter: chooses the one every scan uses. The choice is remembered.
- With none chosen the page says "Pick a card to scan." and the start buttons are off.
- Limit: scanning on the connected adapter may briefly affect the connection.

## Files and exports

- "Live": "Download JSON" (the whole scan), "Download CSV" (the table).
- "Save as" (auto-scan, snapshots): json always; csv and anon-json (JSON with names and addresses anonymised) are optional.

## Where data is stored

- In Glimta's data folder in the user's home: "Saved to ..." in the "Auto-scan" panel and on "Snapshots", "Recordings live in ..." on "History".
- Only what the user sends to Hedy and the licence check leave the computer.

## Root and authorisation

- Glimta does not run as root. From 0.2.0, where NetworkManager manages the WiFi card, scans need no password. Elsewhere, and always in 0.1.x, the system shows its own password prompt for each scan.
- When scans would ask for a password and there is no permanent authorisation, starting auto-scan, a snapshot or a walk-test first offers it: "Authorise and start" / "Start without authorising" (auto-scan), "Authorise" / "Skip for now" (snapshot, walk-test). Authorising asks for the password once; then this account scans without it.
- A failed scan says why: scanning was not authorised (the prompt was dismissed), "WiFi is turned off for this card. Turn it on and try again.", "The card is no longer there. Connect it again, or pick another card."

## Not in this version

- Internet speed test.
- Floor plan or heat map.
- Connecting to networks, changing router or adapter settings, showing WiFi passwords.
- A list of the devices on the user's network.
- Scans scheduled for a later time, alerts and notifications.
