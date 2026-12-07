# Contributing

cyberkit is one file on purpose: `cyberkit.py` must stay importable, runnable
and bundleable on its own. Keep it that way.

## Rules

1. **Standard library only.** No pip dependencies. If a module needs something
   exotic, implement it with the stdlib instead of adding a requirement.
2. **Python 3.8+.** No walrus-only-in-3.9+ syntax, no `match` statements.
3. **One module = one registry entry + one `HELP` string.** The tab bar, the
   dossier, `--list`, the AI retrieval index and the planner all read from the
   registry, so a new entry shows up everywhere automatically.
4. **Every module must be honest.** If the hardware is not there, say so in the
   `HELP` text and in the module output. Do not fake a result.
5. **The assistant must not invent flags.** Commands are assembled from the
   registry plus extracted targets; the model only rewrites text.
6. **The LAB tab never executes what it inspects.**

## Adding a module

```python
def t_mytool(cfg, emit):
    target = cfg.get("target", "").strip()
    emit("working on %s" % target, "info")
    ...

dict(key="mytool", name="My Tool", cat="NET", desc="one-line description",
     fields=[("target", "target", "127.0.0.1")], func=t_mytool),
```

and

```python
HELP["mytool"] = "What it does, what it needs, and how to use it."
```

Then update the docs:

```bash
python3 scripts/gen_modules.py          # regenerate docs/ALL-MODULES.md
python3 -m unittest discover tests -v    # tests must pass
python3 cyberkit.py --list               # module count changes
```

## Tests

```bash
python3 -m py_compile cyberkit.py
python3 -m unittest discover tests -v
```

The suite covers registry integrity (every module has a `HELP` entry, unique
keys, valid defaults), the deterministic planner, the operator chain, the LAB
helpers, the bundle format and the CLI.

## Pull requests

* Keep the diff focused on one thing.
* Add or update a test for behaviour you changed.
* Run the test suite before pushing.
* Describe what you tested and on what hardware, if the change touches
  device-specific code (IR, Wi-Fi, Bluetooth).
