# Glimta

Glimta is a WiFi scanner for Linux. It shows what your computer actually
hears: every network and access point around you, on which band and channel,
how strong, how it is secured, and how the picture changes over time or as you
walk through the house.

It runs on your own machine and opens in your browser, or in a small window of
its own. Scanning needs no account and no internet connection.

![The Live page: spectrum charts for each band and the table of networks](docs/images/live.png)

*Screenshots are taken with the demo data that ships with the source code.*

## What it does

- **Live**: scan now and see each band as a spectrum chart, with the networks
  and access points in tables you can filter by band. The network you are
  connected to gets its own panel with the signal over the last 60 seconds.
- **Auto-scan and History**: record up to 24 scans from one spot, at intervals
  from 30 seconds to an hour, and play the session back later.
- **Snapshots**: give a place a name (an area of a site, for example "Kitchen"
  at "Home"), take eleven scans in a row and get one table of what is heard
  there, with average and range for each network.
- **Walk-test**: carry the computer through the areas of a site while Glimta
  records the connection: signal, bitrate, retries, drops and roams, area by
  area.
- **Export**: JSON and CSV from the Live page. Sessions and snapshots can be
  saved as JSON, CSV or anonymised JSON, the last one for when you want to
  share a scan with someone.
- **Command line**: `glimta-scan` prints the same scan as a table or as JSON.
- **Four languages**: English, Turkish, Swedish and German.

![A finished walk-test: signal across the walk and a table per area](docs/images/walktest.png)

Glimta tries hard not to guess. If `iw` does not report a value, it is shown as
unknown rather than filled in, and charts show gaps where there was no data.

## Community and AI Edition

Everything above is free and works offline. That is the Community Edition.

The AI Edition adds **Hedy**, an assistant you can ask about your WiFi ("why is
it slow in the bedroom?"). You attach a scan, a session, a snapshot or a
walk-test, and Hedy explains what the data shows and what you could try. It can
ask for a new measurement, but nothing is measured or attached without your
approval. The AI Edition is a subscription; see [glimta.app](https://glimta.app).

## Install

Glimta is packaged for Debian, Ubuntu and Fedora. Add the Glimta package
repository once, and your system's normal updates keep Glimta up to date. If
you prefer not to add a repository, you can still install a single package
file by hand (see below).

There are two packages: `glimta` (the scanner and the browser interface) and
`glimta-desktop` (an optional window, so a headless machine does not pull in
GTK).

The repository is signed. The key fingerprint is:

```
C6FF 5613 F4ED 8F03 E5B1 12F2 1CBB E757 2018 8F62
```

**Debian / Ubuntu** (Debian 13, Ubuntu 24.04 and 26.04)

```
sudo install -d -m 0755 /etc/apt/keyrings
sudo curl -fsSLo /etc/apt/keyrings/glimta.asc https://packages.glimta.app/apt/glimta.asc
printf 'Types: deb\nURIs: https://packages.glimta.app/apt\nSuites: stable\nComponents: main\nSigned-By: /etc/apt/keyrings/glimta.asc\n' | sudo tee /etc/apt/sources.list.d/glimta.sources > /dev/null
sudo apt update && sudo apt install glimta
sudo apt install glimta-desktop    # optional window
```

If curl is not installed, install it first with `sudo apt install curl`.
Updates come with the rest of your system: `sudo apt update && sudo apt upgrade`.

**Fedora** (Fedora 43 and 44)

```
sudo dnf config-manager addrepo --from-repofile=https://packages.glimta.app/rpm/glimta.repo
sudo dnf install glimta
sudo dnf install glimta-desktop    # optional window
```

The first install asks you to import the Glimta key twice: once for the
repository index, then again for the packages. Both times, check that the
fingerprint it shows is the one above (dnf prints it without spaces) before
you answer yes. On Fedora 43 the line
`repomd.xml GPG signature verification error: Signing key not found` may
appear before the first question; the key is just not imported yet, and the
install goes on once you accept it. Updates come with the rest of your
system: `sudo dnf upgrade`.

**A single package file, without the repository**

The packages of each release are also on the
[releases page](https://github.com/ardadonmezer/glimta/releases/latest).
Download the files for your system and install them:

```
sudo apt install ./glimta_0.2.0_all.deb
sudo apt install ./glimta-desktop_0.2.0_all.deb    # optional window
```

```
sudo dnf install ./glimta-0.2.0-1.fc44.noarch.rpm
sudo dnf install ./glimta-desktop-0.2.0-1.fc44.noarch.rpm    # optional window
```

Installed this way, Glimta is not updated automatically. Download the new
files and install them again when a new version comes out.

**Arch Linux** (AUR)

The AUR package is not published yet. Until it is, build the package from this
repository:

```
git clone https://github.com/ardadonmezer/glimta.git
cd glimta/packaging/aur && makepkg -si
```

The AUR package is a single package; the window's libraries (`python-gobject`,
`webkitgtk-6.0`) are optional dependencies.

Glimta needs Python 3.11 or newer, `iw` and polkit. It has been tested on
Ubuntu 26.04 and Fedora 44 with iw 6.17.

**Removing Glimta and the repository**

```
sudo apt remove glimta glimta-desktop
sudo rm /etc/apt/sources.list.d/glimta.sources /etc/apt/keyrings/glimta.asc
sudo apt update
```

```
sudo dnf remove glimta glimta-desktop
sudo rm /etc/yum.repos.d/glimta.repo
sudo rpmkeys --delete c6ff5613f4ed8f03e5b112f21cbbe75720188f62
```

**Other distributions**

The repository and the package files are built for Debian, Ubuntu and
Fedora. On other distributions, including openSUSE and AlmaLinux / RHEL,
they do not install or do not run.

## First run

Start **Glimta** from your application menu, or run `glimta` in a terminal. It
opens `http://127.0.0.1:8765` in your browser. **Glimta (Window)** does the
same in its own window.

Glimta itself never runs as root. Where NetworkManager manages the
WiFi card, Glimta asks NetworkManager to scan and reads the result
as an ordinary user, with no password. Where it does not, the scan
goes through a small helper that polkit authorises, and that asks
for your password.

When you start an auto-scan, a snapshot or a walk-test and the scans would
ask for a password, Glimta offers to authorise scanning for your account
permanently, so a long recording is not stopped by a password prompt nobody
answers. You can take that back at any
time with "Revoke scan authorisation" at the bottom of the page, or with
`glimta-scan-authorize revoke`.

## Command line

```
glimta                      # start the interface and open the browser
glimta --no-browser         # start it without opening a browser
glimta-desktop              # the same interface in a window
glimta-scan                 # one scan as a table
glimta-scan --json          # one scan as JSON
glimta-scan --list-interfaces
glimta-scan-authorize status|grant|revoke
```

If the computer has more than one WiFi adapter, `--interface` picks the one to
scan with. Glimta does not choose one for you silently; it tells you which
bands each adapter can hear.

`glimta-scan` exits with one of these codes:

| Code | Meaning |
|---|---|
| `0` | The scan succeeded. |
| `2` | No usable WiFi adapter, or more than one and none chosen; also a bad option. |
| `3` | The scan could not be run or failed, including a refused scan. |
| `4` | The radio was busy (often NetworkManager); try again in a second. |
| `5` | The scan was still running when Glimta stopped waiting: an unanswered password prompt, or a scan NetworkManager accepted and did not finish. |

`--lang` sets the language (`en`, `tr`, `sv`, `de`). Without it Glimta follows
your system locale and falls back to English.

## Privacy

Scanning never leaves your computer. The web interface listens on 127.0.0.1
only. There is no telemetry and no update check.

Two things use the internet: licence actions (activating, checking a
subscription) and the Hedy questions you send. Both go to Glimta's server at
`api.glimta.net`, which passes Hedy questions on to a language model.

When you send a question to Hedy, the attached records go in anonymised form.
Network names, your site and area names and hardware (MAC) addresses are
replaced by placeholders, and so are those names when you type them in the
question exactly as they are saved. Channels, signal levels, security types
and vendor names are sent, together with the rest of what you type, as you
typed it. "Show what would be sent" shows the exact request before you press
Send. The table that maps the placeholders back to the real names stays in the
conversation file on your computer.

![A snapshot of one area: the merged table of what is heard there](docs/images/snapshot.png)

## Your data

| What | Where |
|---|---|
| Scans and auto-scan sessions | `~/.local/share/glimta/scans/` |
| Sites, areas, snapshots, walk-tests | `~/.local/share/glimta/sites/` |
| Hedy conversations | `~/.local/share/glimta/hedy/` |
| Licence | `~/.config/glimta/license.json` |
| Permanent scan authorisation | `/etc/polkit-1/rules.d/45-glimta-scan.rules` |

(`XDG_DATA_HOME` and `XDG_CONFIG_HOME` are respected.)

Removing the package removes the program and the polkit rule. Your scans,
sites and conversations stay in your home directory until you delete them. If
you have an AI Edition licence, press "Deactivate this device" on the Licence
page first to free the slot.

## Known limitations

See [CHANGELOG.md](CHANGELOG.md) for what is not there yet and the rough edges
we know about.

## Contributing, security, licence

- How to build, test and send changes: [CONTRIBUTING.md](CONTRIBUTING.md)
- Reporting a security problem: [SECURITY.md](SECURITY.md)
- Glimta is licensed under the Apache License 2.0 ([LICENSE](LICENSE)).
  Third-party data and attributions are listed in [NOTICE](NOTICE).
