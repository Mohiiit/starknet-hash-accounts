#!/usr/bin/env python3
"""Build the patched Argent 0.5.0 account and the two Sam verifier classes."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent / "argent/contracts/accounts-and-lattice"


def build(compiler, version, project):
    env = dict(os.environ, ASDF_SCARB_VERSION=version)
    first = subprocess.check_output([compiler, "--version"], text=True, env=env).splitlines()[0]
    if first.split()[:2] != ["scarb", version]:
        raise ValueError(f"Expected Scarb {version}; found {first}")
    subprocess.run([compiler, "--profile", "release", "build"], cwd=project, env=env, check=True)


def export(label, source, output):
    target = output / label
    for suffix in [".contract_class.json", ".compiled_contract_class.json"]:
        shutil.copyfile(str(source) + suffix, str(target) + suffix)
    result = subprocess.check_output(["node", SOURCE / "tools/id.mjs", target], text=True)
    (output / f"{label}-id.json").write_text(result)
    print(label, json.loads(result)["classHash"], flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        project = Path(tmp) / "argent"
        shutil.copytree(SOURCE / "argent/hash", project, ignore=shutil.ignore_patterns("target"))
        with (HERE / "argent.patch").open("rb") as patch:
            subprocess.run(["patch", "-s", "-p1"], cwd=project, stdin=patch, check=True)
        build(os.getenv("SCARB210", "scarb"), "2.10.1", project)
        export("account", project / "target/release/argent_ArgentAccount", output)
    project = HERE / "verifiers"
    build(os.getenv("SCARB218", "scarb"), "2.18.0", project)
    for label in ["wots", "ground"]:
        export(label, project / f"target/release/argent_ratchet_verifiers_{label.title()}", output)


if __name__ == "__main__":
    main()
