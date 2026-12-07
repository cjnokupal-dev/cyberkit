# Security policy

## Reporting

If you find a vulnerability in cyberkit itself (not in a target), open a private
security advisory on the repository, or email the maintainer. Please do not
open a public issue for an unfixed vulnerability.

## Scope

This is an offensive security toolkit. It is designed to be used against
systems you own or have explicit written permission to test.

The project deliberately ships **without** authorisation prompts or refusal
layers: an operator who has the toolkit already has the capability, and
sandboxes belong in the testing environment, not in the tool. That is a
conscious design decision, not an oversight.

What this means in practice:

* You are responsible for every system you point the toolkit at.
* Many modules send traffic to third-party infrastructure the moment they run.
* Some modules require root and touch the local radio, which affects other
  devices on the same network.

## The LAB tab

`scriptscan` exists precisely because tooling downloaded from the internet is
untrusted. It analyses Python, JavaScript and zip files **without importing,
executing or extracting them**, so an obfuscated loader cannot run while you
inspect it. Prefer it over running a dropped script to "see what it does".

## Bundled models

`bundle` embeds GGUF models with a sha256 manifest and verifies them on
extraction. The bundled build trusts only the models it carries — a stray
`.gguf` in `~/models/gguf` will not be loaded by a bundled build.

## Sessions

`~/cyberkit/session.jsonl` records every run with its configuration. It can
contain target addresses, credentials passed as arguments and captured output.
Keep it out of shared storage and out of version control — it is listed in
`.gitignore` for that reason.
