# Version is written here by hand, and a test holds it against pyproject.toml.
#
# The tempting alternative - %%global version %%(python3 -c "...read pyproject
# .toml...") - was tried and rejected: %%(...) expands when the spec is PARSED,
# which happens before %%prep unpacks anything, with the shell's working
# directory wherever rpmbuild was invoked rather than inside the sources. In a
# mock or koji build the spec is parsed from SPECS/ with no source tree beside
# it at all, so the command would read nothing and the version would silently
# become empty. A wrong version that builds is worse than one that is copied.
#
# So it is copied, and tests/test_packaging.py fails when the two differ. That
# is the automation; a CI step that rewrites this line is still worth having,
# but it is not what stops the drift.
Name:           glimta
Version:        0.1.5
Release:        1%{?dist}
Summary:        Simple, honest WiFi scanning and analysis for Linux

License:        Apache-2.0
URL:            https://glimta.app
# No tarball is produced yet - this names the one a release will make.
Source0:        %{name}-%{version}.tar.gz

BuildArch:      noarch

BuildRequires:  python3-devel
# The rest of the Python build requirements are not written here:
# %%generate_buildrequires below takes them from pyproject.toml - the build
# backend from [build-system] (setuptools, and wheel where that setuptools still
# asks for it) and the runtime dependencies, fastapi and uvicorn, which %%check
# imports because the suite imports what the application imports. A list kept
# by hand here was a list that could be short of one: python3-setuptools was,
# and so was python3-wheel on Enterprise Linux 10.
#
# What stays is what %%pyproject_buildrequires does not add: the suite's own
# tools, and the two validators %%check calls (desktop-file-validate,
# appstream-util).
BuildRequires:  python3-pytest
BuildRequires:  python3-httpx
BuildRequires:  desktop-file-utils
BuildRequires:  libappstream-glib
# Build-time only, and not a Requires - see the Recommends below, which is
# unchanged. One test starts --reload for real and asserts the watcher thread
# comes up; without watchfiles that code warns and continues, and the test
# fails. The second real .deb build found it that way, and %%check here runs
# the same suite in the same kind of minimal buildroot.
BuildRequires:  python3-watchfiles

# pkexec is assumed to come from the polkit package on Fedora; verify with
# `rpm -qf $(command -v pkexec)` on the Fedora 44 box (still open). Not
# checkable from this Ubuntu machine (no dnf, no rpm); the repo is on a
# partition Fedora 44 mounts too, so it is a reboot away, not a copy.
#
# pkcheck needs the same verification, for the same Requires: line. On
# Ubuntu 26 it is owned by polkitd, a package pkexec Depends on at a pinned
# version - so Requires: polkit already covers it there whatever polkitd's
# own package split looks like. Fedora's polkit has historically NOT split
# pkexec/pkcheck/polkitd into separate packages the way Debian does, so this
# Requires is expected to already be enough - `rpm -qf $(command -v pkcheck)`
# on the Fedora 44 box is what turns that from an expectation into a fact.
# See glimta/core/authorize.py:is_authorised - if pkcheck is genuinely
# absent it answers "cannot determine" rather than guessing, so a packaging
# gap here would be a real capability loss, not a crash.
Requires:       iw
Requires:       polkit
Requires:       python3-fastapi
Requires:       python3-uvicorn
# Not for the icons to be FOUND - the theme lookup needs no package for
# that - but because rpm insists every directory in the payload has an owner,
# and %%{_datadir}/icons/hicolor/*/apps belongs to this one. Without it the
# build emits unowned-directory warnings and the package would create
# directories it does not own. The .deb needs no equivalent: dpkg has no
# concept of directory ownership, and debian/control says so where somebody
# would otherwise add one to match this line.
Requires:       hicolor-icon-theme

# Measured, not assumed: watchfiles is imported inside watch_and_restart,
# reached only from --reload, and its absence is already handled with a
# message.
#
# This line was a dead letter until pyproject.toml stopped asking for
# uvicorn[standard]: the generated Requires: python3.14dist(uvicorn[standard])
# pulled watchfiles in as mandatory whatever was written here, along with four
# more the application never calls. The two Requires below are still right -
# both are imported unconditionally - and nothing needs deleting by hand,
# because the automatic Requires follows the metadata, which changed.
Recommends:     python3-watchfiles

%description
Glimta scans the wireless networks around you and shows what is actually
there: signal strength, channel, width, generation and how crowded each band
is. It reads what iw reports and nothing more - a field it cannot determine is
shown as unknown rather than guessed or interpolated.

The interface is a local web page, served on 127.0.0.1 and opened in your
browser; there is also a command-line scanner. Scanning needs privilege, and
Glimta asks for it through polkit rather than installing a sudoers rule.

# A subpackage, not a Recommends on the main package: dnf installs weak deps by
# default, so a Recommends would pull python3-gobject + webkitgtk6.0 and the
# GTK/WebKit libraries behind them onto every headless install. This mirrors
# debian/control's second binary package.
#
# gtk4 is NOT a Requires here: webkitgtk6.0 depends on it, and the
# uvicorn[standard] decision was to not name a dependency another one pulls.
# glimta/desktop/main.py does call gi.require_version("Gtk", "4.0").
#
# !!! UNVERIFIED !!! No rpmbuild on this machine (Ubuntu 26). The package names
# python3-gobject / webkitgtk6.0 are from the desktop window's notes; confirm on
# Fedora 44 with `dnf repoquery --requires webkitgtk6.0` and
# `rpm -q python3-gobject`.
%package desktop
Summary:        Glimta in a desktop window
Requires:       %{name} = %{version}-%{release}
Requires:       python3-gobject
Requires:       webkitgtk6.0

%description desktop
A GTK4 window that shows the Glimta web interface without a browser tab. It
starts the same glimta server as a child process and points a WebKitGTK view
at it, so there is one server and one interface, not two.

The base glimta package opens the interface in your browser and needs none of
the GUI libraries this subpackage pulls in.

%prep
%autosetup

%generate_buildrequires
%pyproject_buildrequires

%build
%pyproject_wheel
# The same generators the .deb and the development installer call, so all
# three ship the same files. Neither script creates directories, hence mkdir.
mkdir -p %{_builddir}/generated
sh packaging/build-helper.sh %{_builddir}/generated/glimta-scan-helper
sh packaging/build-authorize-helper.sh %{_builddir}/generated/glimta-scan-authorize-helper

%install
%pyproject_install
%pyproject_save_files glimta

# %%{_libexecdir} is /usr/libexec on Fedora, which is the path real.py's
# HELPER_PATH names and the polkit action authorises. Debian has no such macro
# and the same path was written out by hand there; the two agree, and that is
# the only reason one HELPER_PATH can serve both.
install -D -m 0755 %{_builddir}/generated/glimta-scan-helper %{buildroot}%{_libexecdir}/glimta-scan-helper
install -D -m 0644 packaging/polkit/net.glimta.scan.policy %{buildroot}%{_datadir}/polkit-1/actions/net.glimta.scan.policy

# The second privileged helper (glimta/core/authorize.py) and its own action,
# net.glimta.authorize - see the comment above %%postun below for why this
# package now carries a scriptlet where it used to carry none.
install -D -m 0755 %{_builddir}/generated/glimta-scan-authorize-helper %{buildroot}%{_libexecdir}/glimta-scan-authorize-helper
install -D -m 0644 packaging/polkit/net.glimta.authorize.policy %{buildroot}%{_datadir}/polkit-1/actions/net.glimta.authorize.policy

install -D -m 0644 packaging/net.glimta.Glimta.desktop %{buildroot}%{_datadir}/applications/net.glimta.Glimta.desktop
# The desktop subpackage's launcher. Different basename because both land in
# %%{_datadir}/applications and rpm would flag a duplicate. The glimta-desktop
# console script itself is already put in %%{_bindir} by %%pyproject_install
# above and is packaged in %%files desktop, not removed like the helper.
install -D -m 0644 packaging/net.glimta.Glimta.Window.desktop %{buildroot}%{_datadir}/applications/net.glimta.Glimta.Window.desktop

# The AppStream metadata, for software centres. Same component id as the
# launcher it names (net.glimta.Glimta.desktop).
install -D -m 0644 packaging/net.glimta.Glimta.metainfo.xml %{buildroot}%{_metainfodir}/net.glimta.Glimta.metainfo.xml

# The application icon, into the theme where the .desktop file's
# Icon=net.glimta.Glimta is looked up. Nine PNG sizes and the scalable SVG -
# exactly the renders that exist under packaging/icons/, no more. hicolor
# also defines 36, 72, 96 and 192; nothing is put there, because a Threshold
# theme rescales the nearest size rather than showing no icon.
#
# A loop rather than ten lines, and install rather than cp, because the
# destination NAME is the whole job: each file has to arrive as
# net.glimta.Glimta.<ext> in a directory named for its size, and the sources
# are called icon-teal-<size>.png.
#
# The same mapping is written again in debian/rules. Deliberate, and tested
# on both sides - like the two copies of the %%{_bindir} helper removal below.
# packaging/build-helper.sh's "one generator" rule does not reach this: it
# exists because the shim's CONTENT differs between targets and had to stop
# being written in three places. These files are byte-for-byte identical
# everywhere; there is nothing to generate, only a table to copy.
#
# !!! UNVERIFIED !!! No rpmbuild on this machine. What has been
# checked is the loop itself - run against a staging directory, it produces
# the ten files under the right names, and gtk-update-icon-cache accepts the
# resulting tree against the real hicolor index.theme. Whether %%install
# accepts it is for the Fedora 44 test machine.
for size in 16 22 24 32 48 64 128 256 512; do
    install -D -m 0644 packaging/icons/png/icon-teal-$size.png \
        %{buildroot}%{_datadir}/icons/hicolor/${size}x${size}/apps/net.glimta.Glimta.png
done
install -D -m 0644 packaging/icons/svg/icon-teal.svg \
    %{buildroot}%{_datadir}/icons/hicolor/scalable/apps/net.glimta.Glimta.svg

# [project.scripts] makes a console script for each helper too, and both land
# in %%{_bindir}. Both copies are deleted: each polkit action names its own
# /usr/libexec path, so a second copy elsewhere would look runnable and not be
# authorised. %%pyproject_save_files classifies modules and not executables, so
# the removed files are not in %%{pyproject_files} either - nothing else needs
# adjusting.
rm -f %{buildroot}%{_bindir}/glimta-scan-helper
rm -f %{buildroot}%{_bindir}/glimta-scan-authorize-helper

%check
# %%pytest does run from the unpacked source root, but it also puts the
# BUILDROOT copy of the package first on PYTHONPATH - that is the whole point
# of the macro, and the standard Fedora practice: test what was installed, not
# what is in the source tree.
#
# Most of the suite does not notice. tests/*.py reach their data through an
# explicit FIXTURES = Path(__file__).parents[1] / "fixtures", which is the
# source root no matter what sys.path says. MockScanner() is the exception: its
# default fixture directory is
#     Path(glimta.__file__).resolve().parent.parent / "fixtures"
# which under %%check resolves to %%{buildroot}%%{python3_sitelib}/fixtures. The
# recordings are deliberately not packaged, so nothing is there and every
# parameterless MockScanner() fails. Not a hypothetical: the first real %%check
# on the Fedora test machine reported 45 failures and 34 errors, all of them
# from that one root.
#
# So the source fixtures/ is linked to where the installed package looks for
# it, for the length of %%check only. This is the mirror image of the .deb
# problem rather than a copy of it: Debian runs the suite from the source tree
# (see override_dh_auto_test in debian/rules), where fixtures/ already sits
# beside the package, while Fedora runs it from the installed one, where it
# does not. Each layer needs the opposite correction.
#
# %%{python3_sitelib} needs no definition of its own here: python3-devel
# brings python-rpm-macros, which defines it, and %%pyproject_install above
# already installs into that very directory - so the link is placed exactly
# where the package itself went, by the same name for it.
#
# The trap removes the link on failure as well as success. It is not in
# %%files, so leaving it would raise an "unpackaged files" warning - and worse,
# leave an absolute symlink pointing into the build tree inside the buildroot.
#
# !!! UNVERIFIED !!! Written from the failure report, not from a green build.
# rpmbuild does not exist on this machine (Ubuntu 26, no rpm), so all that has
# been checked here is that ln -sfn and rm -f behave as written against a mock
# directory layout - that the link lands where %%pytest will look, and that
# removing it does not touch the source fixtures/. Confirming the %%check
# itself needs rpmbuild: the repo is on a partition Fedora 44 also mounts, so
# that is a reboot into the other distribution, not a file copy.
desktop-file-validate %{buildroot}%{_datadir}/applications/net.glimta.Glimta.desktop
desktop-file-validate %{buildroot}%{_datadir}/applications/net.glimta.Glimta.Window.desktop
# --nonet: a buildroot has no network, and the screenshot addresses are not
# this build's to check.
appstream-util validate-relax --nonet %{buildroot}%{_metainfodir}/net.glimta.Glimta.metainfo.xml

ln -sfn "$(pwd)/fixtures" "%{buildroot}%{python3_sitelib}/fixtures"
trap 'rm -f "%{buildroot}%{python3_sitelib}/fixtures"' EXIT
%pytest

# No %%post, on purpose - and %%postun exists for exactly one file, not for the
# reasons a packaging scriptlet usually gets added:
#
#  1. polkit action files need no reload. Verified by hand on two
#     distributions - copy the .policy in, pkexec honours it immediately.
#  2. There is no systemd unit to enable or restart.
#  3. The desktop database is updated by file triggers on modern Fedora, so
#     update-desktop-database in a scriptlet would be redundant.
#
# SELinux file contexts are not touched here either. /usr/libexec and
# /usr/share/polkit-1/actions produced the right contexts unaided on Fedora 44
# with SELinux enforcing, with no AVC denials; that finding is a verification
# item for the test machine rather than a scriptlet in this file.
#
# %%postun below is unrelated to all three: /etc/polkit-1/rules.d/45-glimta-scan.rules
# is written at runtime by `glimta-scan-authorize grant` (glimta/core/authorize.py),
# never by this package, so rpm has no record of it and will not remove it on
# its own. Left behind, it would permanently authorise unattended scanning for
# whichever account granted it, on a machine that no longer has Glimta
# installed to explain why.
%postun
# $1 is the number of packages of this name left after this operation - 0
# means a full removal, and anything else means an upgrade (a new version's
# %%post already ran). An upgrade must not undo a grant made under the
# previous version.
if [ "$1" -eq 0 ]; then
    rm -f %{_sysconfdir}/polkit-1/rules.d/45-glimta-scan.rules
fi

%files -f %{pyproject_files}
%license LICENSE
%doc README.md
%{_bindir}/glimta
%{_bindir}/glimta-scan
# glimta-scan-authorize (grant | revoke | status), the user-facing CLI for the
# permanent scan authorisation. Listed by hand for the same reason glimta and
# glimta-scan above are: %%pyproject_save_files classifies modules, not the
# console scripts [project.scripts] drops in %%{_bindir}, so none of the three
# reach %%{pyproject_files}. Unlike the two -helper scripts, it is NOT removed
# in %%install - it is an ordinary unprivileged command and belongs in PATH.
# Its absence here is what aborted the first Fedora 44 rpmbuild at check-files:
# "Installed (but unpackaged) file(s) found: /usr/bin/glimta-scan-authorize".
# dh_install only warns on the same gap, which is why the .deb never showed it.
%{_bindir}/glimta-scan-authorize
%{_libexecdir}/glimta-scan-helper
%{_libexecdir}/glimta-scan-authorize-helper
%{_datadir}/polkit-1/actions/net.glimta.scan.policy
%{_datadir}/polkit-1/actions/net.glimta.authorize.policy
%{_datadir}/applications/net.glimta.Glimta.desktop
%{_metainfodir}/net.glimta.Glimta.metainfo.xml
# One glob, not ten lines: rpm expands it when the package is assembled. It
# matches files and not the size directories, which is the point - those
# belong to hicolor-icon-theme, and the Requires above is what gives them an
# owner. A missing render would fail the build here rather than ship a
# package with a hole in it.
%{_datadir}/icons/hicolor/*/apps/net.glimta.Glimta.*

# The desktop subpackage: just the console script and its launcher. The icon it
# names (Icon=net.glimta.Glimta) is shipped by the main package, which
# Requires: %%{name} above guarantees is installed. %%pyproject_save_files
# classifies modules and not executables, so glimta-desktop is not in
# %%{pyproject_files} and listing it here claims it once, not twice.
#
# !!! UNVERIFIED !!! No rpmbuild here; that %%pyproject_install writes
# %%{_bindir}/glimta-desktop for the [project.scripts] entry is assumed from
# how it treats glimta and glimta-scan. Confirm on Fedora 44.
%files desktop
%{_bindir}/glimta-desktop
%{_datadir}/applications/net.glimta.Glimta.Window.desktop

%changelog
* Thu Dec 24 2026 Glimta <maintainer@glimta.app> - 0.1.5-1
- Write CSV text that starts like a formula with an apostrophe in front.

* Thu Dec 24 2026 Glimta <maintainer@glimta.app> - 0.1.4-1
- Read scan results from the kernel directly; read the text iw prints where
  that is not possible.

* Wed Dec 23 2026 Glimta <maintainer@glimta.app> - 0.1.3-1
- Read out-of-range numbers in scan data as unknown; show control characters
  in a network name in escaped form.

* Tue Dec 15 2026 Glimta <maintainer@glimta.app> - 0.1.2-1
- Read the network name from iw link when iw dev omits it.

* Sat Dec 05 2026 Glimta <maintainer@glimta.app> - 0.1.1-1
- Debian: Glimta could not find iw, because Debian keeps it in /usr/sbin,
  which is not on a normal user's PATH. The interface list and the
  connection panel stayed empty. Glimta now looks in the usual places itself.
- The glimta-desktop package did not declare that it needs Python.
- AppStream metadata, so software centres can show Glimta's description,
  icon and screenshots.
- The RPM spec takes its build requirements from pyproject.toml, so it also
  builds on Enterprise Linux 10.

* Sat Aug 22 2026 Glimta <maintainer@glimta.app> - 0.1.0-1
- Initial packaging release.
