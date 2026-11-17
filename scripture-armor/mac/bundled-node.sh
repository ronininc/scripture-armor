# Scripture Armor — bundled Node runtime check for the shell installers.
# Sourced by install-armor.sh and install-daemon.sh (POSIX sh compatible).
#
# armor_bundled_node <bundle-root>
#   Not a packaged bundle (no BUNDLE.json)  -> prints nothing, returns 2.
#   Packaged bundle whose runtime/node files all match BUNDLE.json (both
#   runtime.node.files[] and the bundle's own files[] records)
#                                            -> prints the node path, returns 0.
#   Anything else (no runtime record, mismatch, missing file) -> returns 1.
# It never runs the binary it is judging, and never falls back to a Node on
# PATH or in Homebrew: Node is verified with shasum and plutil only.
armor_bundled_node() {
  _abn_root=$1
  _abn_manifest="$_abn_root/BUNDLE.json"
  [ -f "$_abn_manifest" ] || return 2
  _abn_bin=$(/usr/bin/plutil -extract runtime.node.binary raw -o - "$_abn_manifest" 2>/dev/null) || { echo "error: this Scripture Armor bundle carries no verified Node runtime" >&2; return 1; }
  [ "$_abn_bin" = "runtime/node/bin/node" ] || { echo "error: unexpected bundled Node path: $_abn_bin" >&2; return 1; }
  _abn_count=0
  _abn_i=0
  while _abn_rel=$(/usr/bin/plutil -extract "runtime.node.files.$_abn_i.path" raw -o - "$_abn_manifest" 2>/dev/null); do
    case "$_abn_rel" in runtime/node/*) ;; *) echo "error: invalid bundled Node record: $_abn_rel" >&2; return 1 ;; esac
    case "$_abn_rel" in *..*) echo "error: invalid bundled Node record: $_abn_rel" >&2; return 1 ;; esac
    _abn_want=$(/usr/bin/plutil -extract "runtime.node.files.$_abn_i.sha256" raw -o - "$_abn_manifest" 2>/dev/null) || return 1
    _abn_got=$(/usr/bin/shasum -a 256 "$_abn_root/$_abn_rel" 2>/dev/null | /usr/bin/awk '{print $1}')
    if [ -z "$_abn_got" ] || [ "$_abn_got" != "$_abn_want" ]; then
      echo "error: bundled Node runtime failed verification: $_abn_rel" >&2; return 1
    fi
    # The same bytes must be pinned in the bundle-wide file list.
    if ! /usr/bin/grep -q "\"sha256\": \"$_abn_want\"" "$_abn_manifest"; then
      echo "error: bundled Node runtime is not pinned in BUNDLE.json files: $_abn_rel" >&2; return 1
    fi
    _abn_count=$((_abn_count + 1))
    _abn_i=$((_abn_i + 1))
  done
  [ "$_abn_count" -gt 0 ] || { echo "error: bundled Node runtime record lists no files" >&2; return 1; }
  [ -x "$_abn_root/$_abn_bin" ] || { echo "error: bundled Node runtime is not executable" >&2; return 1; }
  printf '%s\n' "$_abn_root/$_abn_bin"
  return 0
}
