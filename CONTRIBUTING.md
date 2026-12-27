# Contributing to Glimta

Thanks for taking a look. Bug reports, recordings from adapters we have not
seen and small fixes are all welcome. For anything larger, please open an
issue first so we can agree on the approach before you spend time on it.

## Setting up

On Ubuntu or Debian:

```
sudo apt install git python3 python3-venv iw pkexec
```

On Fedora:

```
sudo dnf install git python3 iw polkit
```

Then, in a clone of the repository:

```
python3 -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'
```

`glimta --mock` runs the interface on recorded scans that ship with the
package (`glimta/core/scanner/mock_fixtures/`), so you can work on most of it
without touching a real adapter. Real scans from a
checkout work with the default, `--scan-via=auto`, where NetworkManager manages
the card. The pkexec helper does not work from a checkout; where NetworkManager
cannot scan, use `glimta --scan-via=sudo`.

The desktop window needs the system's GTK and WebKit bindings
(`python3-gi gir1.2-webkit-6.0` on Ubuntu, `python3-gobject webkitgtk6.0` on
Fedora); they do not come from pip.

## Running the tests

```
pytest -q -rs
```

A full run takes a while, around 15 to 20 minutes on a desktop machine.
About 250 tests drive the real page in a headless browser. They use the first
of Chromium, Chrome or Edge they find on your `PATH`, and are skipped if there
is none, so a run without a browser is fast but not complete.

Two more checks, the same ones CI runs:

```
pytest -m packaging     # builds the .deb; needs debhelper and dh-python
ruff check --no-cache --isolated --select E9 --target-version py311 glimta
```

The second one catches syntax that only newer Python versions accept; Glimta
supports Python 3.11. `pip install -e '.[audit]'` installs ruff.

## How the code is written

- English for code, comments, tests and commit messages. Start the commit
  subject with the part you touched: `core:`, `web:`, `desktop:`, `tests:`,
  `docs:`, `tools:` or `packaging:`.
- Don't guess. If the data does not say something, the value is `null` and the
  page says unknown. A chart shows a gap where there was no measurement.
- Nothing under `glimta/core/` imports the web, CLI or i18n layers;
  `tests/test_layering.py` checks this.
- Code outside `glimta/core/scanner/` takes the models and the code
  vocabularies from `glimta/core/models/`, and from the scanner package
  only the scanner contract; `tests/test_scanner_boundary.py` checks this.
- Every sentence a user can see is a key in `glimta/locales/en.json`, with the
  same key in the other languages. Code passes keys around, never English text.
- A test that sweeps for something (a leaked name, a missing key) should be
  shown to fail when you plant what it looks for. Several tests here do exactly
  that; please keep the habit.
- When you explain a choice in a comment, point at code or tests in this
  repository.
- The files in `fixtures/` are iw output the tests run against; the five
  the mock reads by default are in `glimta/core/scanner/mock_fixtures/`.
  Most are real recordings with every network name, address and
  other identifying detail replaced by made-up ones; a few were written
  by hand. `fixtures/README.md` says which is which. If you add a
  recording, replace those details before you commit it.
- `tests/vectors/` holds shared test-vector data files, with synthetic
  values only.

## User-facing text and translations

The English text is frozen, and translations are kept in step with it by the
maintainer. If you think a sentence is wrong, unclear or
badly translated, please open an issue and quote it. A pull request that
changes `glimta/locales/` has to pass `tests/test_i18n.py`: every language has
the same keys as English, placeholders are kept, and the plural forms each
language needs are there.

## Sign your commits

Glimta uses the [Developer Certificate of Origin](https://developercertificate.org/).
By adding a `Signed-off-by` line to a commit you state that you wrote the
change, or otherwise have the right to submit it under the project's licence.
`git commit -s` adds the line for you:

```
Signed-off-by: Your Name <you@example.com>
```

## Security

Please don't report security problems in public issues. [SECURITY.md](SECURITY.md)
explains how to reach us privately.

## Licence

Glimta is licensed under the Apache License 2.0. Contributions are accepted
under the same licence.
