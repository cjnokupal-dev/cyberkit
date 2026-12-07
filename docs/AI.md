# The offline AI

cyberkit's assistant runs **entirely on the device**. There is no API key, no
account, no telemetry and no outbound connection from the assistant path.

```
you ──► cyberkit ──► llama-server (127.0.0.1:18081-18120) ──► local GGUF
                                    └──► llama-cli one-shot fallback
```

---

## Getting a model

Any GGUF chat model works. Small instruct models are the right choice on a phone.

```bash
mkdir -p ~/models/gguf
# copy e.g. Qwen2.5-0.5B-Instruct-Q4_K_M.gguf or SmolLM2-135M-Instruct-Q4_K_M.gguf there
python3 cyberkit.py ai action=status
```

Resolution order:

```
CYBERKIT_OMNI_MODEL  →  CYBERKIT_AI_MODEL  →  ~/.omni_core/config.json model_path
                     →  ~/models/gguf (auto-ranked: qwen > smollm > coder, then q4km > smaller)
```

Pin one explicitly:

```bash
python3 cyberkit.py ai action=model model=/path/to/model.gguf
python3 cyberkit.py ai action=model model=auto        # back to auto-ranking
```

## Runtime requirements

`llama-server` and `llama-cli` from llama.cpp must be on `PATH`. On Termux:

```bash
pkg install llama.cpp
```

`llama-server` is used for interactive chat (it keeps the model warm between
questions). `llama-cli` is the fallback for one-shot calls. The port is derived
from a hash of the model filename so two different models never collide.

---

## Grounded answers

The model is **not** asked to invent commands. The pipeline is:

1. **Deterministic retrieval** — the registry is searched for the module the
   question is about. Keywords, aliases and the HELP text are matched.
2. **Injection** — the real `HELP` text, the module's input fields and its
   defaults are pasted into the prompt as a NOTE.
3. **Rewrite** — the model only rephrases the NOTE into an answer.

If no module matches, the assistant is asked for a short honest answer or is
told it does not know. It never fabricates a flag.

Verify it yourself:

```bash
python3 cyberkit.py ai action=ask q="what does softap do?"
python3 cyberkit.py ai action=offline     # lists every network path the assistant uses
```

---

## The operator loop

A goal becomes an ordered chain of exact module calls. The chain is built from
the registry, never from the model.

```bash
$ python3 cyberkit.py ai action=op q="scan 10.10.0.0/24 then grab banners"
goal     scan 10.10.0.0/24 then grab banners
step 1   portscan     python3 cyberkit.py portscan host=10.10.0.0/24
step 2   banner       python3 cyberkit.py banner host=10.10.0.0/24
```

Goals are split on `then`, `after that`, `followed by`, `->`, `;`. Each fragment
is planned separately and the extracted targets (host, url, port) propagate to
every stage that needs them.

When a single goal implies a sequence, a playbook fills it in:

| goal | chain |
|---|---|
| crack the wifi password | `wifi` → `handshake` → `wpacrack` |
| set up an evil twin | `wifi` → `softap` → `eviltwin` |
| enumerate subdomains | `subenum` → `dnsxfr` → `takeover` |
| intercept traffic | `arpmitm` → `dnsspoof` |
| recon a site | `http` → `secheaders` → `techfp` |
| control the tv | `tvscan` → `tvctl` |
| flood a host | `httpflood` → `slowloris` |

`run=YES` executes the chain in order:

```bash
python3 cyberkit.py ai action=op q="scan 10.0.0.0/24 then grab banners" run=YES
```

In the UI: `^A` opens the assistant, `^R` runs the single suggestion, `^Y` runs
the whole chain.

---

## omni — the assistant with memory

`omni` keeps a SQLite brain at `~/.omni_core/omni_memory.db` with three
tables: `memories`, `knowledge` and `conversations`. Plus an editable
`persona.json`.

```bash
python3 cyberkit.py omni action=remember content="lab subnet is 10.10.0.0/24" category=lab
python3 cyberkit.py omni action=recall q=lab
python3 cyberkit.py omni action=forget id=1

python3 cyberkit.py omni action=learn title="notes" content="the router is at 10.10.0.1"
python3 cyberkit.py omni action=learn_file file=~/my-project

python3 cyberkit.py omni action=persona                       # show
python3 cyberkit.py omni action=persona field=owner value="Operator"

python3 cyberkit.py omni action=train                         # dataset + axolotl config
```

`action=train` writes `~/omni_training/omni_dataset.jsonl` in ChatML format
(supported by llama.cpp, Axolotl and LLaMA-Factory), an eval split and an
Axolotl config, so the memory can be turned into a fine-tuned model later.

---

## Shipping the AI inside the file

```bash
python3 cyberkit.py bundle --model ~/models/gguf/qwen05-q4.gguf
# -> cyberkit-standalone.pyz
```

The bundle is a **zipapp**: one file that contains `cyberkit.py`, the GGUF
models and `cyberkit_manifest.json` (name, size, sha256 per model).

On first run the bootstrap extracts each model to `~/.cyberkit/models`, verifies
the sha256 and sets `CYBERKIT_BUNDLE=1`. The bundled models then take priority
over anything in `~/models/gguf`, so a copy of the file always behaves the same.

```bash
python3 cyberkit-standalone.pyz bundle --verify cyberkit-standalone.pyz
python3 cyberkit-standalone.pyz ai action=model
```

> The bundle carries the **models**. It does not carry `llama-server`, which is
> a native binary — install llama.cpp on the target machine.

---

## Performance notes

On a mid-range phone with a 0.5B Q4 model:

| operation | time |
|---|---|
| cold start (server load + first token) | 30–60 s |
| warm answer | 5–10 s |
| generation speed | 5–8 tok/s on 6 threads |

Keep it in mind when scripting: prefer the deterministic planner over asking the
model, and do not start two model processes at once — they fight over the same
port.

---

## Troubleshooting

| symptom | fix |
|---|---|
| `ai action=status` says no model | drop a `.gguf` into `~/models/gguf` |
| answers are empty | `ai action=status` shows the last error; check the model loads |
| the model talks about the wrong thing | the retrieval matched another module — name the module key explicitly |
| the assistant refuses | it is not a policy layer; the prompt just asks for a short technical answer. Try `action=ask q="..."` with a concrete question |
