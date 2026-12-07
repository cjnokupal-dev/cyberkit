# Module reference

83 modules in 13 tabs. Every module has a `HELP` entry; run
`python3 cyberkit.py help <key>` for the live text.

Legend: **root** = needs `su`; **net** = touches the network.

---

## AI — the operator assistant

| key | what it does |
|---|---|
| `ai` | Coder135: local GGUF assistant. `action=status/ask/explain/suggest/op/chat/models/model/offline/bundle` |
| `omni` | Persistent assistant: SQLite memory, persona, knowledge, training export, vision |

## NET — scanning and services

| key | what it does | root | net |
|---|---|:-:|:-:|
| `portscan` | threaded TCP connect scan over a port range or list | | ✔ |
| `banner` | grab a service banner and fingerprint it | | ✔ |
| `tls` | certificate, protocol and cipher inspector | | ✔ |
| `cidr` | host discovery / port sweep across a subnet | | ✔ |
| `reverseip` | PTR lookup for an address | | ✔ |
| `tlsscan` | bulk TLS handshake sweep | | ✔ |

## RECN — reconnaissance

| key | what it does | root | net |
|---|---|:-:|:-:|
| `subenum` | subdomain enumeration with a built-in wordlist | | ✔ |
| `dns` | raw DNS client (A/AAAA/NS/CNAME/MX/TXT) | | ✔ |
| `dnsxfr` | DNS zone transfer attempt | | ✔ |
| `takeover` | dangling-CNAME / subdomain takeover check | | ✔ |
| `whois` | whois / RDAP lookup | | ✔ |
| `jsapi` | extract API endpoints and secrets from JavaScript | | ✔ |
| `emailsec` | SPF / DKIM / DMARC analysis | | ✔ |
| `robots` | fetch and summarise robots.txt and sitemaps | | ✔ |

## WEB — application testing

`http` `secheaders` `methods` `sqli` `xss` `lfi` `dirbrute` `fuzz` `jwt` `waf`
`techfp` `fullscan` `redirect` `ssrf` `crlf` `cmdi` `cors` `cookies` `graphql`

All network-facing. `fullscan` chains headers + tech fingerprint + WAF + CORS +
cookies + robots + redirect in one pass.

## CRYP — hashes and encoding

`hashid` `hashcrack` `hashgen` `encode` `rot` `xor` `passgen` `wordlist`

`hashcrack` is a local dictionary attack — it reads a wordlist, it does not
contact any service.

## EXPL — payloads and load

`payload` (payload library per protocol) · `loadtest` (local throughput check)

## WIFI — wireless

| key | what it does | root |
|---|---|:-:|
| `wifi` | Android scan results via `cmd wifi` | |
| `wifiatk` | deauth / injection attacks against the local radio | ✔ |
| `handshake` | sniff EAPOL to a pcap for offline cracking | ✔ |
| `wpacrack` | offline handshake / PMKID dictionary cracking | |
| `wpspin` | WPS PIN attack against the access point | ✔ |
| `wifikeys` | read stored Wi-Fi passwords from the device | ✔ |
| `eviltwin` | rogue AP on the local radio | ✔ |
| `softap` | real Android tethering AP + captive test portal | |

## MITM — interception

`arpmitm` · `dnsspoof` — both need root and a shared LAN.

## ATK — load and application attack

`httpflood` `slowloris` `synflood` `tlsflood` `smash` `smuggle` `cachepoison`
`wafevade` `bruteforce` `sqlixt` `shelllisten`

`synflood` and `shelllisten` need root.

## BT — bluetooth

`btrecon` (bonded devices) · `btconnect` (pair/connect) · `btspam` (BLE advert
spam) · `btpower` (adapter on/off)

Live scanning, pairing and spam need bluez and an exposed HCI controller.

## IOT — smart devices and TV

`tvscan` (discover Roku, Samsung, LG, Chromecast, ADB boxes) ·
`tvctl` (power, volume, navigation, apps)

## FLIP — Flipper Zero companion

| key | status on a phone |
|---|---|
| `flipper` | support matrix for the whole suite |
| `ir` | **real** infrared transmit through the Android `consumer_ir` HAL (root) |
| `subghz` | offline `.sub` / RAW codec — no sub-GHz radio on a phone |
| `rfid` | offline EM4100 decoder and `.rfid` generator — no 125 kHz coil |
| `nfc` | offline NDEF builder / `.nfc` parser — no NFC frames exposed |
| `ibutton` | offline Dallas CRC8 and `.ibtn` generator — no 1-Wire port |
| `badusb` | DuckyScript → HID reports, types only into an existing `/dev/hidg0` |
| `gpio` | Flipper 18-pin GPIO map and Android port probe |

The `ir/` folder holds the Flipper `.ir` databases (tv, audio, projector, ac):

```bash
python3 cyberkit.py ir action=file file=ir/tv.ir button=Power
python3 cyberkit.py ir action=universal          # sweep 137 power codes
```

## LAB — safe analysis of untrusted tooling

| key | what it does |
|---|---|
| `scriptscan` | static analysis of Python/JS/zip drops. Never imports, executes or extracts them. |
| `combo` | offline email:password list stats, dedupe and domain ranking |
| `phonelab` | phone number normalisation and validation. Sends nothing. |

---

## Adding a module

```python
dict(key="mytool", name="My Tool", cat="NET", desc="one-line description",
     fields=[("host", "host / ip", "127.0.0.1"),
             ("port", "port", "80")], func=t_mytool),
```

plus a `HELP["mytool"]` string. The tab bar, dossier, `--list`, the AI retrieval
index and the planner all pick it up automatically.
