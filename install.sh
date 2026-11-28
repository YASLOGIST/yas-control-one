#!/bin/sh
# YAS Control One — public portable CLI installer for macOS and Linux.
# Requirements: Python 3.9+, curl, sha256sum/shasum. No root/sudo.
set -eu
# Resolve a single immutable commit for code and checksum. This prevents
# mismatched CDN cache versions during rapid release deployments.
REV="${YASCTL_RELEASE_COMMIT:-}"
if [ -z "$REV" ]; then
  REV=$(curl --proto '=https' --tlsv1.2 -fsSL     "https://api.github.com/repos/YASLOGIST/yas-control-one/commits/main"     | python3 -c 'import sys,json;print(json.load(sys.stdin)["sha"])')
fi
case "$REV" in
  *[!0123456789abcdef]*|"") echo "Invalid release SHA" >&2; exit 1 ;;
esac
[ "${#REV}" -eq 40 ] || { echo "Invalid release SHA length" >&2; exit 1; }
REPO="https://raw.githubusercontent.com/YASLOGIST/yas-control-one/$REV"
if ! command -v python3 >/dev/null 2>&1; then
  echo "Python 3.9+ is required. Install Python, then retry." >&2
  exit 1
fi
if ! command -v curl >/dev/null 2>&1; then
  echo "curl is required." >&2
  exit 1
fi
DEST="$HOME/.local/share/yas-control-one"
BIN="$HOME/.local/bin"
if [ -e "$BIN/yasctl" ] && [ "${YASCTL_OVERWRITE:-0}" != "1" ]; then
  echo "Existing yasctl detected. No changes made. To replace deliberately: YASCTL_OVERWRITE=1" >&2
  exit 2
fi
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT HUP INT TERM
curl --proto '=https' --tlsv1.2 -fsSL "$REPO/yasctl.pyz" -o "$TMP/yasctl.pyz"
curl --proto '=https' --tlsv1.2 -fsSL "$REPO/yasctl.sha256" -o "$TMP/yasctl.sha256"
python3 - "$TMP/yasctl.pyz" "$TMP/yasctl.sha256" <<'PY'
import hashlib, pathlib, sys
archive=pathlib.Path(sys.argv[1]).read_bytes()
expected=pathlib.Path(sys.argv[2]).read_text().split()[0].strip()
actual=hashlib.sha256(archive).hexdigest()
if actual!=expected:
    raise SystemExit("FAILED: archive SHA256 mismatch")
print("Verified archive SHA256:",actual)
PY
mkdir -p "$DEST" "$BIN"
chmod 700 "$DEST"
install -m 600 "$TMP/yasctl.pyz" "$DEST/yasctl.pyz"
cat > "$TMP/yasctl" <<'SHIM'
#!/bin/sh
exec python3 "$HOME/.local/share/yas-control-one/yasctl.pyz" "$@"
SHIM
install -m 700 "$TMP/yasctl" "$BIN/yasctl"
echo "YAS Control One installed at $BIN/yasctl"
echo "Run: $BIN/yasctl version"
echo "Add $BIN to PATH if not already present."
