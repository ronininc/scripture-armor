#!/bin/sh
# Scripture Armor card loader. Runs Scripture Armor from this card on a Mac without installing it:
#   ./armor load                 verify the platform image, attach it read-only, start protection (group "protect")
#   ./armor status               everything Armor can report without changing anything (group "status")
#   ./armor tools list           the tools and groups
#   ./armor tools describe NAME  one tool's inputs, or one group's members
#   ./armor tools call NAME [--input JSON]     one tool
#   ./armor tools group NAME [--input JSON]    a group of tools
#   ./armor unload               stop protection started from this card, then detach the image
# Options: ARMOR_IDENTITY_DIR=<absolute dir> selects the identity (default: Armor's own default for this user).
# Removing the card while protection runs stops it: Armor runs from the card's image, not from this Mac.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
IMG_NAME=$(awk '/\.dmg$/{print $2; exit}' "$HERE/platform/SHA256SUMS")
IMG="$HERE/platform/$IMG_NAME"
WANT=$(awk -v n="$IMG_NAME" '$2==n{print $1}' "$HERE/platform/SHA256SUMS")
die() { echo "armor: $*" >&2; exit 70; }
[ -f "$IMG" ] || die "platform image missing: $IMG"
mounted() { hdiutil info | awk -v img="$IMG" 'index($0,"image-path")==1 { p=$0; sub(/^image-path[ \t]*:[ \t]*/,"",p); f=(p==img) } f && /\t\/Volumes\// { n=split($0,a,"\t"); print a[n]; exit }'; }
attach() {
  MP=$(mounted || true)
  if [ -z "${MP:-}" ]; then
    echo "armor: verifying platform image (sha256)…" >&2
    GOT=$(shasum -a 256 "$IMG" | awk '{print $1}')
    [ "$GOT" = "$WANT" ] || die "platform image does not match platform/SHA256SUMS (got $GOT) — not attached"
    MP=$(hdiutil attach -nobrowse -readonly -noautoopen "$IMG" | awk -F'\t' '/\/Volumes\//{print $NF; exit}')
    [ -n "$MP" ] || die "could not attach the platform image"
  fi
  ARMOR="$MP/Scripture Armor.app/Contents/Resources/armor"
  NODE="$ARMOR/runtime/node/bin/node"
  [ -x "$NODE" ] || die "bundled runtime missing in the image"
}
tools() {
  attach
  if [ -n "${ARMOR_IDENTITY_DIR:-}" ]; then exec "$NODE" "$ARMOR/armor-tools.mjs" "$@" --identity-dir "$ARMOR_IDENTITY_DIR"; fi
  exec "$NODE" "$ARMOR/armor-tools.mjs" "$@"
}
cmd=${1:-help}; [ $# -gt 0 ] && shift
case "$cmd" in
  load)   tools group protect "$@" ;;
  status) tools group status --continue-on-failure "$@" ;;
  tools)  tools "$@" ;;
  unload)
    attach
    if [ -n "${ARMOR_IDENTITY_DIR:-}" ]; then "$NODE" "$ARMOR/armor-tools.mjs" group unload --identity-dir "$ARMOR_IDENTITY_DIR"; else "$NODE" "$ARMOR/armor-tools.mjs" group unload; fi
    hdiutil detach -quiet "$MP" && echo "armor: platform image detached" >&2 ;;
  *) sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
