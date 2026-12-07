# cyberkit

**A single-file offensive security toolkit with a curses TUI and a local offline AI operator.**
Runs on a phone (Termux), a laptop, a VPS — pure Python 3 standard library, no pip install.

[![CI](https://github.com/cjnokupal-dev/cyberkit/actions/workflows/ci.yml/badge.svg)](https://github.com/cjnokupal-dev/cyberkit/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/cjnokupal-dev/cyberkit)](https://github.com/cjnokupal-dev/cyberkit/releases/latest)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

```
python3 cyberkit.py
```

> **One file, AI included.** The [v3.7 release](https://github.com/cjnokupal-dev/cyberkit/releases/tag/v3.7)
> ships `cyberkit-standalone.pyz` — the whole toolkit with the GGUF models embedded.
> Download it, run it, the assistant works offline. No pip, no model download.

---

## What it is

`cyberkit.py` is one file. No dependencies, no build step, no package manager.
83 modules grouped into 13 tabs, a live telemetry console, and an AI assistant
that runs a GGUF model **on the device CPU** and drives the toolkit for you.

| | |
|---|---|
| **Language** | Python 3.8+ (stdlib only) |
| **Dependencies** | none (`requests`, `rich`, `curl_cffi` are *not* required) |
| **AI runtime** | `llama.cpp` (`llama-server` / `llama-cli`), optional |
| **Network** | the assistant never phones home; offensive modules do what they say |
| **Platforms** | Android/Termux, Linux, macOS, Windows (WSL) |

---

## Quick start

### On a phone (Termux)

```bash
pkg install python git llama-cpp
git clone https://github.com/cjnokupal-dev/cyberkit.git ~/cyberkit
cd ~/cyberkit && bash scripts/install_termux.sh
```

Or grab the self-contained build — toolkit + AI models in one file:

```bash
pkg install python llama-cpp
wget https://github.com/cjnokupal-dev/cyberkit/releases/download/v3.7/cyberkit-standalone.pyz
python3 cyberkit-standalone.pyz
```

Full instructions: [docs/INSTALL.md](docs/INSTALL.md)

### On any machine

```bash
git clone https://github.com/cjnokupal-dev/cyberkit.git
cd cyberkit
python3 cyberkit.py --list          # every module, one line each
python3 cyberkit.py --list WIFI     # only one tab
python3 cyberkit.py help softap     # full description, inputs, example
python3 cyberkit.py portscan host=10.0.0.1 ports=1-1024
python3 cyberkit.py                 # launch the TUI
```

### UI keys

| Key | Action |
|---|---|
| `^A` | coder135 assistant console |
| `^B` / `^N` / `F3` | previous / next tab |
| `^P` | numbered tab picker (touch friendly) |
| `F1` / `^G` | module dossier |
| `F2` / `^F` | find module |
| `ENTER` | run the selected module |
| `TAB`, arrows | move between fields and modules |
| `^R` | re-run / run the AI suggestion |
| `^Y` | run the whole AI chain |
| `^E` / `^L` / `^Q` | export / clear / quit |

---

## The offline AI

The assistant is **entirely local**. It uses a GGUF model through llama.cpp on the
CPU. There is no API key, no account, no telemetry.

```bash
# put a model in ~/models/gguf/  (e.g. Qwen2.5-0.5B-Instruct Q4_K_M)
python3 cyberkit.py ai action=status
python3 cyberkit.py ai action=ask q="what does softap do?"
python3 cyberkit.py ai action=offline        # prove it never leaves the device
```

Model resolution order:

```
CYBERKIT_OMNI_MODEL  →  CYBERKIT_AI_MODEL  →  ~/.omni_core/config.json
                     →  ~/models/gguf (auto-ranked)
```

### Answers are grounded, not hallucinated

The model never invents flags. Every command it suggests is assembled from the
**real module registry**: default field values plus targets extracted from your
text (host, url, ports, mac, ssid, passphrase, hash, iface, brand, button,
protocol). The planner is deterministic; the model only rewrites the result.

### The operator loop

`ai action=op` turns a goal into an ordered chain of exact module calls:

```bash
$ python3 cyberkit.py ai action=op q="scan 10.10.0.0/24 then grab banners"
goal     scan 10.10.0.0/24 then grab banners
step 1   portscan     python3 cyberkit.py portscan host=10.10.0.0/24
step 2   banner       python3 cyberkit.py banner host=10.10.0.0/24
```

Playbooks cover the common goals (wifi crack → capture → crack, evil twin,
subdomain takeover, mitm, site recon, tv control, …). Add `run=YES` to execute
the chain in order.

### Self-contained build (models inside the file)

Ship the AI with the toolkit — one file, one command, no separate model download:

```bash
python3 cyberkit.py bundle --model ~/models/gguf/qwen05-q4.gguf
# -> cyberkit-standalone.pyz

python3 cyberkit-standalone.pyz      # full toolkit, offline AI, nothing to install
```

The bundle is a zipapp carrying the GGUF files plus a sha256 manifest. On first
run the models are streamed out to `~/.cyberkit/models`, the hashes are verified,
and the assistant runs from there. Release builds are published on the
[Releases page](https://github.com/cjnokupal-dev/cyberkit/releases).

> The bundle needs `llama-server` / `llama-cli` present on the target machine.
> The models travel inside the file; the llama.cpp runtime is a native binary and
> cannot be embedded portably.

### Persistent memory (omni)

`omni` is the assistant with a brain: a SQLite store of memories, a knowledge
base and conversation turns, plus an editable persona.

```bash
python3 cyberkit.py omni action=remember content="lab subnet is 10.10.0.0/24"
python3 cyberkit.py omni action=ask q="what do you remember about the lab?"
python3 cyberkit.py omni action=learn_file file=~/my-project
python3 cyberkit.py omni action=train     # ChatML dataset + Axolotl config
```

---

## Modules

83 modules, 13 tabs.

| Tab | Count | Modules |
|---|---|---|
| **AI** | 2 | `ai` `omni` |
| **NET** | 6 | `portscan` `banner` `tls` `cidr` `reverseip` `tlsscan` |
| **RECN** | 8 | `subenum` `dns` `dnsxfr` `takeover` `whois` `jsapi` `emailsec` `robots` |
| **WEB** | 19 | `http` `secheaders` `methods` `sqli` `xss` `lfi` `dirbrute` `fuzz` `jwt` `waf` `techfp` `fullscan` `redirect` `ssrf` `crlf` `cmdi` `cors` `cookies` `graphql` |
| **CRYP** | 8 | `hashid` `hashcrack` `hashgen` `encode` `rot` `xor` `passgen` `wordlist` |
| **EXPL** | 2 | `payload` `loadtest` |
| **WIFI** | 8 | `wifi` `wifiatk` `handshake` `wpacrack` `wpspin` `wifikeys` `eviltwin` `softap` |
| **MITM** | 2 | `arpmitm` `dnsspoof` |
| **ATK** | 11 | `httpflood` `slowloris` `synflood` `tlsflood` `smash` `smuggle` `cachepoison` `wafevade` `bruteforce` `sqlixt` `shelllisten` |
| **BT** | 4 | `btrecon` `btconnect` `btspam` `btpower` |
| **IOT** | 2 | `tvscan` `tvctl` |
| **FLIP** | 8 | `flipper` `ir` `subghz` `rfid` `nfc` `ibutton` `badusb` `gpio` |
| **CTRL** | 2 | `ctrl` `captive` |
| **LAB** | 3 | `scriptscan` `combo` `phonelab` |

Full per-module documentation lives in the file itself:
`python3 cyberkit.py help <module>`, or press `F1` in the UI.

---

## CTRL — control the devices on your own network

The CTRL tab manages the network **you already run**: who is on it, and how
much of it each device gets.

```bash
python3 cyberkit.py ctrl action=status                    # live device roster
python3 cyberkit.py ctrl action=watch seconds=60          # report devices as they join
python3 cyberkit.py ctrl action=block mac=aa:bb:cc:dd:ee:ff   # cut a device off
python3 cyberkit.py ctrl action=isolate mac=aa:bb:cc:dd:ee:ff # LAN isolation
python3 cyberkit.py ctrl action=quota mac=aa:bb:cc:dd:ee:ff kbps=512
python3 cyberkit.py ctrl action=kick host=galaxy-s21
python3 cyberkit.py ctrl action=rules                     # current policy
```

Enforcement happens at the router: a dedicated `iptables` chain on the AP
interface. A blocked device keeps its Wi-Fi association and goes dark; an
isolated device keeps its gateway and internet but cannot reach anything else
on the LAN.

cyberkit never installs anything on a client, reads a client's storage or
sends commands to it — this is network-layer policy, the same thing a router's
parental controls do. See [docs/CTRL.md](docs/CTRL.md).

---

## Touch

The console is built for a phone screen:

* **tap the tab bar** to switch tabs — the bar scrolls so the active tab is
  always visible and tappable
* **tap a module** in the list to select it
* **tap an input row** to focus that field
* **`^P`** opens a numbered tab picker — tap or press a number 1-15

Termux forwards taps as mouse events, which cyberkit translates. The numbered
picker works even where the terminal does not forward touch.

---

## Hardware reality check

cyberkit is honest about what your device can actually do. Run
`python3 cyberkit.py flipper action=status` for the full matrix.

* **Real on an Android phone**: IR transmit (via the `consumer_ir` HAL),
  Wi-Fi recon, Bluetooth recon, a real tethering soft AP with a captive
  test portal, TCP/UDP scanning, HTTP/TLS/web attacks, IPTV discovery and control.
* **Offline codecs** (the phone has no such radio): sub-GHz, 125 kHz RFID,
  NFC, 1-Wire / iButton, GPIO header.
* **Needs root**: raw sockets, monitor mode, ARP/DNS spoofing, IR transmit.

Anything that needs hardware you do not have says so instead of pretending.

---

## LAB: analyse untrusted tooling safely

`scriptscan` statically analyses Python / JavaScript / zip drops **without
importing, executing or extracting them**:

```bash
python3 cyberkit.py scriptscan action=scan path=~/Downloads
```

It hashes each sample, parses Python with `ast` to list imports, detects
marshal/zlib/base64 loaders, dynamic `exec`/`eval`, anti-debug tricks, Frida
ports, high entropy and absurdly long lines, classifies the family, and returns
a `PLAIN` / `REVIEW` / `SUSPICIOUS` / `QUARANTINE` verdict.

Also offline-only: `combo` (parse/dedupe email:password lists),
`phonelab` (normalize and validate phone numbers).

---

## Repository layout

```
cyberkit.py            the entire toolkit
ir/                    Flipper .ir databases (tv, audio, projector, ac)
docs/                  install guide, module reference, AI and UI guides
scripts/               installer, standalone builder, doc generator
tests/                 smoke tests (stdlib unittest)
.github/workflows/     CI
```

See [docs/INSTALL.md](docs/INSTALL.md) to install it on another phone.
---

## Development

```bash
python3 -m py_compile cyberkit.py     # syntax
python3 -m unittest discover tests -v # smoke tests
python3 cyberkit.py --list            # expect 83 modules
```

Adding a module is one registry entry plus one `HELP` string:

```python
dict(key="mytool", name="My Tool", cat="NET", desc="one-line description",
     fields=[("host", "host", "127.0.0.1")], func=t_mytool),
```

---

## Legal

This toolkit is for testing systems you own or have explicit written permission
to test. It ships with no authorisation prompts because the responsibility is
yours — running it against third-party infrastructure without permission may be
illegal in your jurisdiction. The `LAB` tab exists so that untrusted tooling can
be examined without running it.

## License

MIT — see [LICENSE](LICENSE).
