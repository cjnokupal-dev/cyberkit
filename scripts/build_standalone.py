#!/usr/bin/env python3
"""Build a self-contained cyberkit with the AI models embedded inside.

Usage:
    scripts/build_standalone.py [--model PATH[,PATH...]] [--out FILE]

The result is a zipapp: one file that carries cyberkit.py plus the GGUF
models. On first run the models are extracted to ~/.cyberkit/models, their
sha256 is verified, and the assistant runs fully offline.
"""
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
TOOL = os.path.join(ROOT, "cyberkit.py")


def main(argv):
    model = None
    out = os.path.join(ROOT, "cyberkit-standalone.pyz")
    i = 0
    while i < len(argv):
        a = argv[i]
        if a in ("--model", "-m") and i + 1 < len(argv):
            model = argv[i + 1]
            i += 2
            continue
        if a in ("--out", "-o") and i + 1 < len(argv):
            out = argv[i + 1]
            i += 2
            continue
        if a in ("-h", "--help"):
            print(__doc__)
            return 0
        i += 1
    cmd = [sys.executable, TOOL, "bundle", "--out", out]
    if model:
        cmd += ["--model", model]
    print("+ " + " ".join(cmd))
    return subprocess.call(cmd)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
