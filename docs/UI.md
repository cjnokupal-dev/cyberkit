# The console UI

```
┌ CYBERKIT v3.7 // OPERATOR CONSOLE ──────────────── operator@host  22:14:07 ┐
│  BAT  62%  CPU  14% [##........]  MEM 2.94/3.65G  PROC 431  UP 00:12:44   │
│  NET wlan0 192.168.100.102  PRIV ROOT  AI qwen05-q4.gguf armed             │
│  THREAT ELEVATED [#####.....]  OPS 14  ERR 0  MODULES 83                  │
│  LAST portscan rc=0 0.04s  LOG ~/cyberkit/session.jsonl                    │
├─────────────────────────────────────────────────────────────────────────────┤
│ [ALL] AI NET RECN WEB CRYP EXPL WIFI MITM ATK BT IOT FLIP LAB               │
├──────────────┬──────────────────────────────────────────────────────────────┤
│ MODULES 83   │ PORTSCAN // NET // FIELD 1/3                                 │
│ > Port Scan  │ Port Scanner  threaded TCP connect scan                      │
│   Banner Gr  │ TCP connect scan over a port range or list.                  │
│   TLS Cert   │                                                              │
│   CIDR Sweep │ [ host / ip          ]> 127.0.0.1_                          │
│              │ [ ports (1-1024 or..)]  1-1024                               │
│              │ > python3 cyberkit.py portscan host=127.0.0.1                │
│              ├──────────────────────────────────────────────────────────────┤
│              │ OUTPUT // portscan                                           │
│              │ 22:14:07 target 127.0.0.1 -> 127.0.0.1                      │
│              │ 22:14:07 OPEN   22  ssh                                      │
├──────────────┴──────────────────────────────────────────────────────────────┤
│ coder135 // READY                                                            │
│ # Port Scanner // NET -- TCP connect scan over a port range or list.        │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## Tabs

The tab bar sits under the header. Each tab is one feature group.

| key | action |
|---|---|
| `^B` | previous tab |
| `^N` | next tab |
| `F3` / `^T` | next tab |

Tabs: `ALL AI NET RECN WEB CRYP EXPL WIFI MITM ATK BT IOT FLIP LAB`

From the shell:

```bash
python3 cyberkit.py --list WIFI
```

---

## Telemetry

The header refreshes every two seconds and shows live battery, CPU with a bar,
RAM used/total, process count, uptime, the active interfaces with their
addresses, root state, the active AI model and its state, a **threat meter**
that rises with the number of operations and with any attack module that has
run, the operation and error counters, and the last module with its duration
and return code.

The threat meter reads `DORMANT → LOW → GUARDED → ELEVATED → ACTIVE →
AGGRESSIVE → HOSTILE → CRITICAL → SEVERE → BLACK`.

---

## Keys

| key | action |
|---|---|
| `^A` | open the coder135 assistant console |
| `^B` / `^N` / `F3` / `^T` | switch tab |
| `F1` / `^G` | module dossier (full description, inputs, CLI example) |
| `F2` / `^F` | find a module |
| `ENTER` | run the selected module with the current field values |
| `TAB` | next field |
| `↑` / `↓` | previous / next field |
| `←` / `→` | previous / next module |
| `PgUp` / `PgDn` | scroll the output console |
| `^R` | re-run the module, or execute the AI suggestion |
| `^Y` | execute the whole AI chain (inside the assistant) |
| `^E` | export the current session to JSON |
| `^L` | clear the output console (or the chat) |
| `^Q` / `ESC` | quit |
| `^U` | clear the current field |
| `^C` | stop the running module |

---

## The assistant console

`^A` opens a full-height overlay with a streaming answer, the reference note
the answer was grounded in, and the exact command it wants to run.

```
coder135 // OPERATOR ASSISTANT // GENERATING
  # NOTE: portscan [NET] Port Scanner. TCP connect scan over a port range...
  you> scan 10.0.0.1 top ports
  ai  > The port scanner module matches this request.
  # CHAIN 2 step(s):
  #   1. python3 cyberkit.py portscan host=10.0.0.1
  #   2. python3 cyberkit.py banner
  CHAIN> portscan | banner   [^Y]
  ASK> _
```

* `^R` runs the single suggestion
* `^Y` runs the whole chain, in order, in the background
* `^L` clears the chat

---

## Output and logs

Every run is printed to the output pane with a timestamp and tagged by severity
(`ok`, `err`, `info`, `out`, `meta`), and appended to
`~/cyberkit/session.jsonl`:

```json
{"ts": "2026-12-07T22:14:07", "module": "portscan", "cfg": {...}, "rc": 0, "seconds": 0.04}
```

`^E` exports the current module, its configuration, the output lines and the
assistant log as one JSON file in `~/cyberkit/`.

---

## Running it on a phone

```bash
pkg install python termux-api
python3 cyberkit.py
```

Needs at least an 80×24 terminal — rotate the device if the console is wider
than the screen. Root modules (`ir`, `wifiatk`, `arpmitm`, `synflood`, …)
re-exec themselves through `su`; the app itself does not need to run as root.
