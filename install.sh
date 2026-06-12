#!/usr/bin/env bash
# install.sh — symlink supersecure into Claude Code's skill directory.
# Idempotent: re-running is safe. Refuses to clobber a real directory.

set -euo pipefail

# Resolve this script's directory (the repo root) regardless of where it's invoked from.
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" &> /dev/null && pwd)"
SRC="$SCRIPT_DIR/skill"
DEST_PARENT="${CLAUDE_SKILLS_DIR:-$HOME/.claude/skills}"
DEST="$DEST_PARENT/supersecure"

# 1. Sanity-check source.
if [[ ! -d "$SRC" ]]; then
  echo "ERROR: source directory not found: $SRC" >&2
  echo "       Run install.sh from the supersecure repo root." >&2
  exit 1
fi
if [[ ! -f "$SRC/SKILL.md" ]]; then
  echo "ERROR: $SRC exists but contains no SKILL.md — refusing to install." >&2
  exit 1
fi

# 2. Make sure the parent directory exists.
mkdir -p "$DEST_PARENT"

# 3. Handle existing destination.
if [[ -L "$DEST" ]]; then
  # Existing symlink. Replace if pointing somewhere else; report no-op if same.
  CURRENT_TARGET="$(readlink "$DEST")"
  if [[ "$CURRENT_TARGET" == "$SRC" ]]; then
    echo "supersecure: already installed (symlink → $SRC). No change."
    exit 0
  fi
  echo "supersecure: replacing existing symlink (was → $CURRENT_TARGET)"
  rm "$DEST"
elif [[ -e "$DEST" ]]; then
  # Real directory or file. Refuse to clobber.
  echo "ERROR: $DEST exists and is not a symlink." >&2
  echo "       Refusing to overwrite. Inspect, back up, then remove manually:" >&2
  echo "         mv \"$DEST\" \"${DEST}.bak.\$(date +%s)\"" >&2
  exit 1
fi

# 4. Create symlink.
ln -s "$SRC" "$DEST"
echo "supersecure: installed → $DEST → $SRC"

# 5. Verify it's discoverable.
if [[ -f "$DEST/SKILL.md" ]]; then
  echo "supersecure: SKILL.md is reachable. Run /supersecure in Claude Code to use it."
else
  echo "WARNING: symlink created but $DEST/SKILL.md is not reachable." >&2
  echo "         Inspect the install manually." >&2
  exit 1
fi
