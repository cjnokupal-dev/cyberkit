#!/usr/bin/env bash
# cyberkit installer for Termux (Android).
#
#   bash scripts/install_termux.sh              # install cyberkit + llama.cpp
#   bash scripts/install_termux.sh --standalone # also fetch the AI-bundled build
#   bash scripts/install_termux.sh --no-ai      # skip the model download
#
# Safe to re-run. Everything installs into $HOME, nothing outside it is touched.

set -u

PREFIX="${PREFIX:-$HOME}"
CYBER_DIR="$PREFIX/cyberkit"
REPO="https://github.com/cjnokupal-dev/cyberkit.git"
VERSION="v3.7"
STANDALONE_URL="https://github.com/cjnokupal-dev/cyberkit/releases/download/$VERSION/cyberkit-standalone.pyz"
MODEL_URL="https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct-GGUF/resolve/main/qwen2.5-0.5b-instruct-q4_k_m.gguf"
MODEL_NAME="qwen2.5-0.5b-instruct-q4_k_m.gguf"
MODEL_SHA="74a4da8c9fdbcd15bd1f6d01d621410d31c6fc00986f5eb687824e7b93d7a9db"

WITH_STANDALONE=0
WITH_AI=1

for arg in "$@"; do
    case "$arg" in
        --standalone) WITH_STANDALONE=1 ;;
        --no-ai)      WITH_AI=0 ;;
        -h|--help)    sed -n '2,10p' "$0"; exit 0 ;;
    esac
done

say()  { printf '\033[92m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[93m[!]\033[0m %s\n' "$*"; }
die()  { printf '\033[91m[x]\033[0m %s\n' "$*" >&2; exit 1; }

# ---------------------------------------------------------------- environment
if [ ! -d "$PREFIX" ] || [ ! -f "$PREFIX/bin/sh" ]; then
    warn "This does not look like Termux ($PREFIX/bin/sh not found)."
    warn "Install Termux from F-Droid first: https://f-droid.org/packages/com.termux/"
    exit 1
fi

say "environment"
printf '    termux : %s\n' "$(uname -m)"
printf '    prefix : %s\n' "$PREFIX"
printf '    python : %s\n' "$(python3 -V 2>&1)"

# ---------------------------------------------------------------- packages
say "packages (python, git, llama.cpp)"
if command -v pkg >/dev/null 2>&1; then
    pkg update -y >/dev/null 2>&1
    pkg install -y python git llama-cpp >/dev/null 2>&1 || {
        warn "pkg install failed, trying again without -y"
        pkg install -y python git llama-cpp
    }
else
    warn "pkg not found - install Termux from F-Droid, not the Play Store"
    die "cannot continue without pkg"
fi

for tool in python3 git llama-cli llama-server; do
    command -v "$tool" >/dev/null 2>&1 || die "$tool not found after install"
done
say "  python $(python3 -V 2>&1 | cut -d' ' -f2), llama.cpp $(llama-cli --version 2>&1 | head -1 | tr -d '\n')"

# ---------------------------------------------------------------- toolkit
say "toolkit"
if [ -d "$CYBER_DIR/.git" ]; then
    git -C "$CYBER_DIR" pull --ff-only
else
    mkdir -p "$CYBER_DIR"
    git clone --depth 1 "$REPO" "$CYBER_DIR" 2>/dev/null || {
        warn "git clone failed, trying the release archive"
        curl -fsSL "$REPO/archive/refs/heads/main.tar.gz" | tar -xz -C "$PREFIX" --strip-components=1
        mv "$PREFIX/cyberkit-main" "$CYBER_DIR" 2>/dev/null
    }
fi
[ -f "$CYBER_DIR/cyberkit.py" ] || die "cyberkit.py not found in $CYBER_DIR"
chmod +x "$CYBER_DIR/cyberkit.py" 2>/dev/null
chmod +x "$CYBER_DIR"/scripts/*.py 2>/dev/null
say "  $CYBER_DIR/cyberkit.py"

# ---------------------------------------------------------------- model
if [ "$WITH_AI" = "1" ]; then
    MODEL_DIR="$PREFIX/models/gguf"
    mkdir -p "$MODEL_DIR"
    if [ -f "$MODEL_DIR/$MODEL_NAME" ]; then
        say "model already present: $MODEL_NAME"
    else
        say "model (~469 MB): $MODEL_NAME"
        if command -v curl >/dev/null 2>&1; then
            curl -fL --retry 3 -o "$MODEL_DIR/$MODEL_NAME.part" "$MODEL_URL" \
                && mv "$MODEL_DIR/$MODEL_NAME.part" "$MODEL_DIR/$MODEL_NAME" \
                || warn "download failed - the AI will stay offline"
        else
            warn "curl not found - install it or drop a .gguf into $MODEL_DIR"
        fi
    fi
    if [ -f "$MODEL_DIR/$MODEL_NAME" ]; then
        if command -v sha256sum >/dev/null 2>&1; then
            GOT=$(sha256sum "$MODEL_DIR/$MODEL_NAME" | cut -d' ' -f1)
            if [ "$GOT" = "$MODEL_SHA" ]; then
                say "  checksum verified"
            else
                warn "  checksum mismatch - delete the file and run this again"
            fi
        fi
    fi
fi

# ---------------------------------------------------------------- standalone
if [ "$WITH_STANDALONE" = "1" ]; then
    say "self-contained build (toolkit + AI in one file)"
    OUT="$PREFIX/cyberkit-standalone.pyz"
    if command -v curl >/dev/null 2>&1; then
        curl -fL --retry 3 -o "$OUT.part" "$STANDALONE_URL" \
            && mv "$OUT.part" "$OUT" \
            && say "  $OUT" \
            || warn "standalone download failed"
    fi
fi

# ---------------------------------------------------------------- root
if command -v su >/dev/null 2>&1 && su -c id >/dev/null 2>&1; then
    say "root available - IR transmit, monitor mode and raw sockets will work"
else
    warn "no working su on this device"
    warn "  still fine: scanning, web, crypto, wifi recon, bluetooth, tv, the AI"
    warn "  unavailable: real IR, monitor mode, deauth, ARP/DNS spoofing, SYN flood"
fi

# ---------------------------------------------------------------- verify
say "verify"
python3 "$CYBER_DIR/cyberkit.py" --list | tail -2
python3 "$CYBER_DIR/cyberkit.py" ai action=status 2>&1 | sed -n '1,6p'

cat <<EOF

$(say "installed")
  start the console :  python3 $CYBER_DIR/cyberkit.py
  run a module      :  python3 $CYBER_DIR/cyberkit.py portscan host=127.0.0.1 ports=1-1024
  list modules      :  python3 $CYBER_DIR/cyberkit.py --list
  one tab only      :  python3 $CYBER_DIR/cyberkit.py --list WIFI
  module help       :  python3 $CYBER_DIR/cyberkit.py help softap
  the assistant     :  python3 $CYBER_DIR/cyberkit.py ai action=ask q="what does softap do?"
  offline proof     :  python3 $CYBER_DIR/cyberkit.py ai action=offline

  Add it to PATH:
    echo 'export PATH="$CYBER_DIR:\$PATH"' >> $PREFIX/.bashrc
    ln -sf "$CYBER_DIR/cyberkit.py" $PREFIX/bin/cyberkit

EOF
