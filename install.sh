#!/bin/bash
# ───────────────────────────────────────
# Sentinel — Source-Tree Installer
# ───────────────────────────────────────
#
# This script is for SOURCE-TREE DEVELOPMENT only. For most users:
#
#     pipx install sentinel-mac
#     sentinel install            # ← v0.11+: config + LaunchAgent + start, one shot
#
# Use install.sh when you specifically want one of:
#   - source-tree development (live edits picked up via venv install)
#   - the `sentinel` shell alias added to your rc file
#   - the launchd plist set up automatically (auto-start on login)
#
# For all other cases, prefer `pipx install + sentinel install`.
#
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
VENV_DIR="$SCRIPT_DIR/.venv"
PLIST_NAME="com.sentinel.agent"
PLIST_PATH="$HOME/Library/LaunchAgents/$PLIST_NAME.plist"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

echo ""
echo -e "${CYAN}╔══════════════════════════════════════╗${NC}"
echo -e "${CYAN}║  Sentinel — A seatbelt for your AI   ║${NC}"
echo -e "${CYAN}╚══════════════════════════════════════╝${NC}"
echo ""

# ── Step 1: Check Python ──
echo -e "${YELLOW}[1/6]${NC} Checking Python..."
if command -v python3 &>/dev/null; then
    PY=$(python3 --version)
    echo -e "  ✅ $PY"
else
    echo -e "  ${RED}❌ Python 3 required. Run: brew install python3${NC}"
    exit 1
fi

python3 -I "$SCRIPT_DIR/scripts/dev_launchagent.py" check

# ── Step 2: Create venv & install deps ──
echo -e "${YELLOW}[2/6]${NC} Setting up virtual environment..."
if [ ! -d "$VENV_DIR" ]; then
    python3 -m venv "$VENV_DIR"
    echo -e "  ✅ venv created"
else
    echo -e "  ✅ Using existing venv"
fi

source "$VENV_DIR/bin/activate"
pip install --quiet --upgrade pip
pip install --quiet --force-reinstall --no-deps "$SCRIPT_DIR"
pip install --quiet "$SCRIPT_DIR"
echo -e "  ✅ Dependencies installed"

# ── Step 3: Install terminal-notifier ──
echo -e "${YELLOW}[3/6]${NC} Setting up macOS notifications..."
if command -v terminal-notifier &>/dev/null; then
    echo -e "  ✅ terminal-notifier already installed"
elif command -v brew &>/dev/null; then
    brew install --quiet terminal-notifier
    echo -e "  ✅ terminal-notifier installed via Homebrew"
else
    echo -e "  ⚠️  Homebrew not found — falling back to osascript for notifications"
    echo -e "     For reliable alerts, install Homebrew then run: brew install terminal-notifier"
fi

# ── Step 4: Local notifications only on first installation
umask 077
if [ ! -e "$SCRIPT_DIR/config.yaml" ]; then
    cp "$SCRIPT_DIR/config.example.yaml" "$SCRIPT_DIR/config.yaml"
fi

# ── Step 5: Setup launchd ──
echo -e "${YELLOW}[5/6]${NC} Registering auto-start service..."
mkdir -p "$SCRIPT_DIR/logs"
"$VENV_DIR/bin/sentinel" --config "$SCRIPT_DIR/config.yaml" --once
"$VENV_DIR/bin/python" -I "$SCRIPT_DIR/scripts/dev_launchagent.py" start
echo -e "  ✅ Sentinel service started"

# ── Step 6: Add shell alias ──
SHELL_RC="$HOME/.zshrc"
[ -f "$HOME/.bashrc" ] && [ ! -f "$HOME/.zshrc" ] && SHELL_RC="$HOME/.bashrc"

ALIAS_LINE="alias sentinel=\"${VENV_DIR}/bin/sentinel --config ${SCRIPT_DIR}/config.yaml\""
if grep -q "alias sentinel=" "$SHELL_RC" 2>/dev/null; then
    # Update existing alias — remove old line, append new one
    grep -v "alias sentinel=" "$SHELL_RC" > "${SHELL_RC}.tmp" && mv "${SHELL_RC}.tmp" "$SHELL_RC"
    echo "$ALIAS_LINE" >> "$SHELL_RC"
    echo -e "  ✅ Alias updated in $(basename $SHELL_RC)"
else
    echo "" >> "$SHELL_RC"
    echo "# Sentinel — AI Security Guardian" >> "$SHELL_RC"
    echo "$ALIAS_LINE" >> "$SHELL_RC"
    echo -e "  ✅ Alias added to $(basename $SHELL_RC) — restart terminal or run: source $SHELL_RC"
fi

# ── Done! ──
echo ""
echo -e "${GREEN}══════════════════════════════════════${NC}"
echo -e "${GREEN}  ✅ Installation complete!${NC}"
echo -e "${GREEN}══════════════════════════════════════${NC}"
echo ""
echo "Remote notifications require explicit configuration."
echo -e "  ${YELLOW}Useful commands (restart terminal first):${NC}"
echo -e "  sentinel --once          System snapshot"
echo -e "  sentinel --report        Today's event summary"
echo -e "  sentinel --report 7      Last 7 days summary"
echo -e "  sentinel --test-notify   Test alert to all channels"
echo -e "  sentinel --help          All options"
echo -e ""
echo -e "  ${YELLOW}Service control:${NC}"
echo -e "  launchctl unload $PLIST_PATH   Stop"
echo -e "  launchctl load $PLIST_PATH     Start"
echo -e "  bash $SCRIPT_DIR/uninstall.sh         Uninstall"
echo ""
