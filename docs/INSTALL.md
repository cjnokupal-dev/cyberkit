# Installing cyberkit on another phone

Short version:

```bash
# 1. install Termux from F-Droid (NOT the Play Store build)
# 2. open Termux and run:
pkg install python git llama-cpp
git clone https://github.com/cjnokupal-dev/cyberkit.git ~/cyberkit
cd ~/cyberkit
bash scripts/install_termux.sh
```

Or download the self-contained build and you only need Termux + llama.cpp:

```bash
pkg install python llama-cpp
wget https://github.com/cjnokupal-dev/cyberkit/releases/download/v3.7/cyberkit-standalone.pyz
python3 cyberkit-standalone.pyz
```

---

## Requirements

| | minimum | notes |
|---|---|---|
| Android | 7.0+ | any ABI — Termux handles arm64, arm, x86, x86_64 |
| RAM | 2 GB | 4 GB+ recommended; the AI wants ~700 MB free |
| Storage | 700 MB | toolkit + model + llama.cpp |
| Root | optional | needed for IR, monitor mode, ARP/DNS spoofing, SYN flood |
| Termux | from **F-Droid** | the Play Store version is abandoned and has no `pkg` |

The Play Store Termux has no package manager and will not work. Get it from
<https://f-droid.org/packages/com.termux/>.

---

## Step by step

### 1. Termux

Install from F-Droid, open it once, let it finish the initial setup.

### 2. The dependencies

```bash
pkg update
pkg install python git llama-cpp curl
```

`llama-cpp` is the Termux package of llama.cpp. It provides `llama-server`,
`llama-cli` and `llama-mtmd-cli` — everything the AI needs. No compiling
required.

> The AI is optional. If you only want the toolkit, skip `llama-cpp` and the
> model download.

### 3. cyberkit

```bash
git clone https://github.com/cjnokupal-dev/cyberkit.git ~/cyberkit
cd ~/cyberkit
bash scripts/install_termux.sh
```

The installer is idempotent — re-run it any time to update. It installs the
packages, clones or pulls the repo, downloads the model (with a sha256 check),
detects root, and verifies the install.

Options:

```bash
bash scripts/install_termux.sh --standalone   # also fetch the AI-bundled build
bash scripts/install_termux.sh --no-ai        # toolkit only, no model download
```

### 4. Make it convenient

```bash
echo 'export PATH="$HOME/cyberkit:$PATH"' >> ~/.bashrc
ln -sf "$HOME/cyberkit/cyberkit.py" "$HOME/bin/cyberkit"
```

Then `cyberkit` works from anywhere.

---

## Verify

```bash
cyberkit --list                # 83 modules across 14 tabs
cyberkit --list LAB            # one tab
cyberkit help softap            # full documentation
cyberkit ai action=status       # is the AI ready?
cyberkit ai action=offline      # prove the assistant never leaves the device
cyberkit                       # launch the console
```

A healthy AI status looks like this:

```
binary   /data/data/com.termux/files/usr/bin/llama-cli
model    /data/data/com.termux/files/home/models/gguf/qwen2.5-0.5b-instruct-q4_k_m.gguf  469 MB
endpoint http://127.0.0.1:18120  cold (starts on first ask)
memory   0 facts, 0 knowledge docs, 0 turns in ~/.omni_core
```

The first answer takes 30–60 seconds while the model loads. After that it is
warm and answers in 5–10 seconds.

---

## The two install paths compared

| | source install | standalone build |
|---|---|---|
| size on device | ~470 MB (toolkit + model) | ~570 MB (everything in one file) |
| model location | `~/models/gguf` | extracted to `~/.cyberkit/models` |
| updating | `git pull` | re-download the release |
| AI included | yes, after the model download | yes, already inside |
| model choice | any `.gguf` you drop in | fixed at build time |

The standalone build carries the models but **not** `llama-server` — that is a
native binary, so the target phone still needs `pkg install llama-cpp`.

---

## Without root

Everything except the hardware-dependent modules works unrooted:

**works:** port scan, banner grab, TLS inspection, CIDR sweep, subdomain
enumeration, DNS/AXFR, whois, the whole WEB tab, the CRYP tab, payloads,
Wi-Fi recon, Bluetooth recon, smart TV discovery and control, the LAB tab and
the full AI assistant.

**needs root:** real IR transmit, monitor mode, deauth, handshake capture,
evil twin, ARP/DNS spoofing, SYN flood, DuckyScript over HID.

Root on modern Android means Magisk. cyberkit does not require it and does not
care how you got it — the root modules re-exec themselves through `su` and
report clearly when `su` is unavailable.

---

## Troubleshooting

**`llama-cli: command not found`**
```bash
pkg install llama-cpp
```

**The AI answers are empty**
```bash
cyberkit ai action=status
```
The `error` line shows the last failure. Usually the model did not load —
check `~/models/gguf` and free up memory.

**`source code cannot contain null bytes`**
You downloaded the `.pyz` and renamed it to `.py`. Run it as `python3
cyberkit-standalone.pyz`.

**The screen is too small**
The console needs 80×24. Rotate the device, or use a smaller terminal font.

**`pkg` not found**
You installed the Play Store version of Termux. Uninstall it and get the
F-Droid build.

**The model download is slow or fails**
Download it on a PC and copy it to `~/models/gguf/` over USB, or use the
standalone build which already has it inside.

---

## Updating

```bash
cd ~/cyberkit && git pull
```

Or re-run the installer, which pulls, re-checks the model and verifies
everything.
