# Security policy

Glimta runs two small helpers as root, each through `pkexec` under its own
polkit action, and nothing else in the project is privileged: listing
interfaces, reading the connected link and reading band support all run as an
ordinary user.

Where NetworkManager manages the WiFi card, a scan does not use the helpers at
all: Glimta asks NetworkManager for the scan over D-Bus (with `busctl`, and with
interactive authorisation turned off) and reads the results from the kernel
without privilege, or with an unprivileged `iw` where that is not possible.
Nothing on that path runs as root. The two helpers and their polkit actions are
unchanged:

- `net.glimta.scan` authorises `/usr/libexec/glimta-scan-helper`, which runs
  the scan itself.
- `net.glimta.authorize` authorises `/usr/libexec/glimta-scan-authorize-helper`,
  which does one thing: `grant` writes, and `revoke` removes,
  `/etc/polkit-1/rules.d/45-glimta-scan.rules`, the rule that lets
  `net.glimta.scan` stop asking for a password for the one account that asked.
  The account is taken from `PKEXEC_UID`, never from the command line.

A vulnerability in either path is worth reporting even if it looks minor.

## Supported versions

One: the most recent release. This is a young project with a single maintainer,
and the 0.1 maintenance branch ended with 0.1.5 - a fix ships in the next
release rather than in an update to an older one.

## Reporting a vulnerability

Please use GitHub's private reporting: **Security → Report a vulnerability** on
this repository. That opens a draft advisory only you and the maintainer can
see, and it is the preferred channel because there is no separate security
mailbox to write to - a report sent anywhere else may sit unread.

Please do not open a public issue for a vulnerability. A public issue is the
one place a report becomes an exploit everyone can read before there is
anything to update to.

What helps in a report: the distribution and version, how Glimta was installed
(`.deb`, `.rpm`, AUR, or a source checkout), and the smallest sequence of steps
that shows the problem.

## What to expect

This is a one-person project, so the honest answer is best effort: you will get
an acknowledgement and, once the report is understood, an assessment of whether
it is a vulnerability and what a fix would involve. No response time is promised
here, because a promise nobody is staffed to keep is worse than none. If a
report goes unanswered for a long time, a reminder on the same advisory thread
is welcome.

Credit is given in the advisory unless you ask otherwise.

## Scope notes

Three design decisions are worth knowing before reporting:

- **Each helper is a separate file at a fixed path.** Each polkit action
  authorises its own helper in `/usr/libexec` and nothing else. The console
  scripts of the same names that Python packaging would install into `/usr/bin`
  are deliberately deleted by every packaging in this repository, because a
  second copy under a runnable-looking name would not be the authorised one.
  Finding a shipped `/usr/bin/glimta-scan-helper` or
  `/usr/bin/glimta-scan-authorize-helper` is a bug worth reporting.

- **How a scan gets its privilege is a setting, with written rules.** The
  default, `--scan-via auto`, chooses between NetworkManager and the polkit
  helper only: it never goes to `sudo` or to `direct`, which stay explicit
  choices, and it reports the route it took. The `sudo` path exists for
  development checkouts, where the interpreter lives in a virtualenv that
  `pkexec` refuses on purpose - it is not owned by root and is writable by the
  user. Reports about the development path are still welcome, but that
  difference is intentional.

- **The local server trusts this computer.** Glimta's page is served on the
  loopback address, and the server does not ask who is calling: any process on
  the same machine can use the page and its API, whichever account it runs
  under. Requests a web browser sends from another website are refused. On a
  computer that several people are logged in to, another account can therefore,
  while Glimta runs, see the networks around you and your recordings, start and
  delete measurements, and use the AI analysis and the licence of this
  installation. Do not leave Glimta running on such a computer. Started with
  `--host`, it lets other devices that reach the address look and measure, but
  not delete, and not use the licence or the AI analysis.
