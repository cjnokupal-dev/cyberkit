# Changelog

All notable changes to cyberkit. The toolkit is a single file; versions are
tracked here.

## v3.8 — CTRL tab and touch controls

* **CTRL tab** (2 modules): `ctrl` gives network access control over the
  devices on your own access point — a live roster merged from the ARP table,
  the neighbour table and the DHCP leases, plus `block`, `allow`, `isolate`,
  `quota`, `kick`, `rules` and `flush`, enforced through a dedicated
  `CYBERKIT_CTRL` iptables chain. `captive` shows the devices that joined the
  captive portal and their policy state. Rules persist in
  `~/.cyberkit/acl.json`.
* **Touch support**: taps on the tab bar switch tabs, taps in the module list
  select a module, taps on an input row focus that field. The tab bar now
  scrolls so the active tab is always visible. `^P` opens a numbered tab
  picker for terminals that do not forward taps.
* **Fixes**: `su` resets `HOME` to `/`, which moved the state files (ACL,
  omni database, model cache) out of the user's home — the home directory is
  now carried through the elevation in `CYBERKIT_HOME`. Root-elevated writes
  hand ownership back to the calling user so the unprivileged process can
  still update the policy file.
* The bandwidth quota falls back to `iptables hashlimit` when the kernel does
  not expose the `tc` filter classes Android needs.

## v3.7 — self-contained builds, operator loop, ops console

* **Bundle**: `python3 cyberkit.py bundle` builds a one-file zipapp carrying the
  GGUF models plus a sha256 manifest. First run extracts to `~/.cyberkit/models`
  and verifies the hash, so a copy of the toolkit ships with a working offline
  AI. `bundle --verify` inspects a manifest. `ai action=model` pins/unpins the
  active model; `ai action=offline` proves the assistant never leaves the device.
* **Operator loop**: `ai action=op` turns a goal into an ordered chain of exact
  module calls, with playbook fallbacks (wifi crack, evil twin, subdomain
  takeover, mitm, site recon, tv control, flood) and target propagation across
  stages. `run=YES` executes the chain. In the UI `^Y` runs the chain, `^R` runs
  a single suggestion.
* **Planner fixes**: `scan 10.0.0.0/24 for open 22 and 80` resolves to
  `portscan`, `top N ports` expands to a real port list, bare IP octets are no
  longer parsed as a port, and `secheaders` / `http` / `fullscan` are
  disambiguated.
* **Ops console UI**: live BAT/CPU/RAM/PROC/NET/PRIV telemetry, a THREAT meter
  that rises with operations and attack modules, a live command preview in the
  module card, an animated boot screen with a progress bar.
* **Bug fixes**: the boot loop could never end by itself, so the first keypress
  was always swallowed; the UI only repainted on keypress, leaving telemetry
  stale (now `scr.timeout(250)`).

## v3.6 — tabs and the LAB category

* Visible tab bar for every category (`ALL AI NET RECN WEB CRYP EXPL WIFI MITM
  ATK BT IOT FLIP LAB`), switched with `^B` / `^N` / `F3`.
* `--list <TAB>` prints one tab only.
* New **LAB** tab: `scriptscan` (static analysis of untrusted python/js/zip
  drops — never executes or extracts them), `combo` (offline email:password list
  stats/dedupe/domains), `phonelab` (phone normalisation and validation).

## v3.5 — omni core

* `omni` module: persistent SQLite memory (`~/.omni_core/omni_memory.db`) with
  memories, a knowledge base and conversation turns; editable persona;
  `action=remember/recall/forget/learn/learn_file/persona/train/vision`.
* `action=train` writes a ChatML dataset plus an Axolotl config to
  `~/omni_training`.
* The assistant falls back to omni memory when a question is not a module lookup.

## v3.4 — coder135 assistant

* `ai` module: local GGUF assistant served by `llama-server` on loopback with a
  `llama-cli` one-shot fallback. Grounded answers — deterministic retrieval plus
  injected HELP text; the model only rewrites.
* New UI: live telemetry header, timestamped console, session log,
  `^A` assistant overlay with streaming, `^R` to run a suggestion, per-module
  briefings.

## v3.3 — FLIP suite

* `ir` transmits real infrared through the Android `consumer_ir` HAL (root)
  with a `/dev/lirc0` pulse fallback, and reads Flipper `.ir` databases.
* `subghz`, `rfid`, `nfc`, `ibutton` are offline file codecs for hardware the
  phone does not have. `badusb` compiles DuckyScript to HID reports and only
  types into an existing `/dev/hidg0`. `gpio` is a pinout reference.

## v3.2 — soft AP

* `softap` starts a real Android tethering access point with a captive DNS
  resolver and an HTTP redirect test portal that stores no credentials.

## v3.1 and earlier

* Recon, web, crypto, wireless (monitor mode, deauth, EAPOL capture, PMKID and
  handshake cracking, WPS, stored keys, evil twin), MITM (ARP, DNS), assault
  (HTTP/Slowloris/TLS/SYN flood, request smuggling, desync, cache poisoning,
  WAF evasion, brute force, SQLi), Bluetooth (bonded recon, pair/connect, BLE
  spam, adapter power), smart TV discovery and control.
