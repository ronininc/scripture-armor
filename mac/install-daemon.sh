#!/bin/sh
# The 1.1.1 installer launched the root vaultd, which chrooted SOFT cells.
# That script is kept only under legacy/1.1.1-quarantine/install-daemon.sh
# and this path refuses to install it.
echo "release refused: mac/install-daemon.sh no longer installs the 1.1.1 vault daemon. The chroot cell was quarantined. Use the 1.3.0 scripture-armor tree." >&2
exit 1
