#!/usr/bin/env python3
"""Render signed Argent transfer measurements as a PNG, an accessible table and a README preview."""
import argparse
import csv
import hashlib
import json
import math
import re
import shutil
from datetime import datetime
from collections import defaultdict
from pathlib import Path
from statistics import mean, median
from subprocess import check_output

from argent_matrix import draw_matrix, select_profiles

ROOT = Path(__file__).resolve().parents[1]
LABELS = {"argent": "Argent · Stark ECDSA", "wots-ratchet": "BLAKE2s / WOTS+C", "lms-ground": "LMS ground · cap 65"}
METRICS = (
    ("validation_gas", "Account validation", "Mean Sierra gas"),
    ("validation_steps", "Account validation steps", "Mean raw validation steps"),
    ("signature_felts", "Encoded signature", "Mean felts per signed transfer"),
    ("proof_seconds", "Whole-block STWO proof", "Median seconds per one-transfer block"),
)
HISTORY_SCHEMES = ("argent", "xp", "sp", "blms", "falcon-stored", "ml44")
START = "<!-- argent-benchmark:start -->"
END = "<!-- argent-benchmark:end -->"


def read_campaign(path):
    """Read three distinct measured transfers for each account and reject an incomplete campaign."""
    data = json.loads(path.read_text())
    measured_at = datetime.fromisoformat(data["measured_at"].replace("Z", "+00:00"))
    if measured_at.utcoffset() is None or measured_at.utcoffset().total_seconds() != 0:
        raise ValueError(f"{path}: expected UTC measurement timestamp")
    if not re.search(r"@sha256:[0-9a-f]{64}$", data["image"]):
        raise ValueError(f"{path}: expected a pinned Madara image")
    schemes = data["schemes"]
    if set(schemes) != set(LABELS):
        raise ValueError(f"{path}: expected {list(LABELS)}")
    txs = set()
    for key, rows in schemes.items():
        if len(rows) != 3:
            raise ValueError(f"{key}: expected three signed transfers")
        for row in rows:
            tx = row["tx_hash"]
            if not isinstance(tx, str) or not tx.startswith("0x") or tx in txs:
                raise ValueError(f"{key}: missing or duplicate transaction hash")
            txs.add(tx)
            if row.get("proof_seconds") is not None:
                if row.get("proof_verified") is not True:
                    raise ValueError(f"{path}: STWO proof verification missing for {tx}")
                for digest in ("proof_sha256", "pie_sha256"):
                    if not re.fullmatch("[a-f0-9]{64}", row[digest]):
                        raise ValueError(f"{path}: invalid {digest} for {tx}")
            for field, _, _ in METRICS[:3]:
                value = row[field]
                if type(value) is not int or value <= 0:
                    raise ValueError(f"{key}: invalid {field}")
    times = [row.get("proof_seconds") for rows in schemes.values() for row in rows]
    if any(t is not None for t in times) and not all(
        type(t) in (float, int) and math.isfinite(t) and t > 0 for t in times
    ):
        raise ValueError(f"{path}: incomplete or invalid set of proof timings")
    return data


def class_ids(data):
    """Return the account and verifier identities that determine validation for each group."""
    result = []
    for key, rows in sorted(data["schemes"].items()):
        ids = {(row.get("account_class"), row.get("library_class")) for row in rows}
        if len(ids) != 1:
            return None
        account, verifier = ids.pop()
        if not account or (key != "argent" and not verifier):
            return None
        result.append((key, int(account, 0), int(verifier, 0) if verifier else None))
    return result


def measurement(rows, field):
    """Aggregate three observations using the statistic shown on the chart."""
    values = [row[field] for row in rows]
    return median(values) if field == "proof_seconds" else mean(values)


def display(field, value):
    return f"{value:,.2f} s" if field == "proof_seconds" else f"{value:,.0f}"


def read_archive():
    """Group the pinned archive by campaign and account for the image and full table."""
    groups = defaultdict(list)
    with (ROOT / "benchmarks/argent/results/samples.csv").open(newline="") as f:
        for row in csv.DictReader(f):
            groups[(row["campaign"], row["scheme"])].append(row)
    return groups


def check_history(path, groups):
    """Bind every fresh validation observation in the selected archive replay to its archived transaction."""
    expected = {}
    for scheme in HISTORY_SCHEMES:
        rows = groups["dec08", scheme]
        if len(rows) != 3:
            raise ValueError(f"Incomplete December 8 history for {scheme}")
        for row in rows:
            expected[row["tx_hash"]] = (int(row["validation_sierra_gas"]), int(row["validation_vm_steps"]), int(row["signature_felts"]))
    measured = json.loads(path.read_text())
    actual = {row["transaction"]: (row["validation_gas"], row["validation_steps"], row["signature_felts"]) for row in measured}
    if len(expected) != 18 or len(measured) != len(expected) or actual != expected:
        raise ValueError("Signed-input replay differs from the selected December 8 observations")


def archive_table(groups):
    """Summarize every archived campaign and account, preserving its admission outcome."""
    table = ["| Campaign | Account | Accepted | Sierra gas | Validation steps | Signature felts | STWO seconds |",
             "|---|---|---:|---:|---:|---:|---:|"]
    for (campaign, _), rows in groups.items():
        accepted = sum(r["admission"] == "accepted" for r in rows)
        cells = [campaign, rows[0]["display_name"], f"{accepted}/{len(rows)}"]
        for field in ("validation_sierra_gas", "validation_vm_steps", "signature_felts", "stwo_prove_seconds"):
            values = [float(r[field]) for r in rows if r[field]]
            cells.append("—" if not values else f"{median(values):.2f}" if field == "stwo_prove_seconds" else f"{mean(values):,.0f}")
        table.append("| " + " | ".join(cells) + " |")
    return table


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=Path, required=True)
    parser.add_argument("--history-replay", type=Path, help="Fresh dual-metering observations for the eighteen selected archived signed inputs")
    parser.add_argument("--proof-reference", type=Path, help="Complete previous campaign with actual STWO times")
    parser.add_argument("--source", required=True, help="Short run or commit identifier")
    parser.add_argument("--workflow-url", help="GitHub Actions run that generated the observations")
    parser.add_argument("--output", type=Path, default=ROOT / "results")
    parser.add_argument("--readme", type=Path, default=ROOT / "README.md")
    args = parser.parse_args()
    if args.workflow_url and not re.fullmatch(r"https://github\.com/[\w.-]+/[\w.-]+/actions/runs/[0-9]+", args.workflow_url):
        parser.error("Expected a GitHub Actions run URL")
    campaign = read_campaign(args.run)
    run = campaign["schemes"]
    day = campaign["measured_at"][:10]
    source = f"{day} UTC · {args.source}"
    source_link = f"[{source}]({args.workflow_url})" if args.workflow_url else source
    proof, proof_source, proof_note = None, "", "This run measured validation only."
    retained = False
    if run["argent"][0].get("proof_seconds") is not None:
        proof, proof_source = run, "this run"
        proof_note = "The ratchet campaign generated and verified nine whole-block STWO proofs."
    elif args.proof_reference:
        reference = read_campaign(args.proof_reference)
        if not reference["schemes"]["argent"][0].get("proof_seconds"):
            parser.error("The proof reference must contain nine measured proof times.")
        reference_day = reference["measured_at"][:10]
        ids = class_ids(campaign)
        if ids and ids == class_ids(reference) and campaign["image"] == reference["image"]:
            proof = reference["schemes"]
            proof_source = f"separate {reference_day} run"
            proof_note = (f"Proof timings come from a separate nine-block run on {reference_day} UTC with matching account classes, "
                          "verifier classes and Madara image. This run refreshed validation gas, steps and signature lengths.")
            retained = True
        else:
            proof_note = ("The retained proof run does not establish timings for this combination of account classes, "
                          "verifier classes and Madara image. Only validation is shown.")
    out = args.output
    out.mkdir(parents=True, exist_ok=True)
    history = read_archive()
    if args.history_replay:
        check_history(args.history_replay, history)
        target = out / "argent-history-replay.json"
        if target.resolve() != args.history_replay.resolve():
            shutil.copyfile(args.history_replay, target)
    prior = json.loads((ROOT / "benchmarks/argent-ratchets/prior-argent.json").read_text())
    profiles = select_profiles(run, proof, history, prior, LABELS)
    draw_matrix(profiles, source, proof_source, out / "argent-transfers.png")
    pin = check_output(["git", "rev-parse", "HEAD:benchmarks/argent"], cwd=ROOT, text=True).strip()
    archive_url = f"https://github.com/Mohiiit/cairo-signature-benchmarks/blob/{pin}/results"
    lines = ["# Argent signed transfers", "", source_link, "", f"Madara image `{campaign['image']}`.", "",
             "Each account sent three signed INVOKE v3 transfers of one STRK base unit. Gas, steps and felts are arithmetic means. "
             "Steps cover the account validation frame.", "", proof_note, "",
             "| Account | Validation Sierra gas | Validation steps | Signature felts |",
             "|---|---:|---:|---:|"]
    for key, label in LABELS.items():
        cells = [display(field, measurement(run[key], field)) for field, _, _ in METRICS[:3]]
        lines.append("| " + " | ".join([label, *cells]) + " |")
    lines.extend(["", "[Transfer observations](argent-ratchets.json)"])
    if proof:
        lines.extend(["", "## Whole-block STWO generation", "",
                      "STWO seconds are the median measured `prove_cairo` generation span over three verified one-transfer blocks. "
                      "SNOS execution, setup and proof verification run outside that span. "
                      "SNOS transaction steps include validation, transfer execution and fees. "
                      "Baseline multiples use the unchanged Argent measurement from that proof run.", ""])
        if retained:
            digest = hashlib.sha256(args.proof_reference.read_bytes()).hexdigest()
            lines.extend([f"Reference captured {reference['measured_at']} at revision `{reference.get('revision') or 'unrecorded'}`. Madara image `{reference['image']}`. "
                          f"[Proof observations](../benchmarks/argent-ratchets/reference.json), SHA-256 `{digest}`.", ""])
        lines.extend(["| Account | STWO seconds | Relative to Argent | Mean SNOS transaction steps | Median SNOS seconds |", "|---|---:|---:|---:|---:|"])
        control = measurement(proof["argent"], "proof_seconds")
        for key, label in LABELS.items():
            seconds = measurement(proof[key], "proof_seconds")
            rows = proof[key]
            steps = f"{mean(r['snos_transaction_steps'] for r in rows):,.0f}" if all(r.get('snos_transaction_steps') for r in rows) else "—"
            snos = f"{median(r['snos_seconds'] for r in rows):.2f}" if all(r.get('snos_seconds') for r in rows) else "—"
            lines.append(f"| {label} | {seconds:.2f} | {seconds / control:.2f}× | {steps} | {snos} |")
    lines.extend(["", "## Earlier Argent campaigns", "",
                  "These figures come from the pinned December 8 and 9 campaigns. Each row summarizes three signed inputs. "
                  "Rejected inputs were measured by uncapped validation replay. Only admitted one-transfer blocks have a proof time.", ""])
    if args.history_replay:
        lines.extend(["The selected 18 signed inputs from six December 8 accounts were replayed in both metering modes in this run. "
                      "Gas, raw steps and signature length matched the archived observations for each transaction. "
                      "The historical STWO column retains its original timing. [Per-input replay observations](argent-history-replay.json)", ""])
    lines.extend(archive_table(history))
    prior_groups = defaultdict(list)
    for row in prior:
        prior_groups[row["campaign"], row["scheme"]].append(row)
    lines.extend(["", "## Additional Argent measurements", "",
                  "The image selects one three-input campaign per profile. It prefers the current control and ratchets, then the matched December 8 matrix, the December 9 additions and the earlier builds. Repeated profiles retain their separate measurements below. The cap-75 pilot was admitted and measured through SNOS. Its blocks have no recorded STWO time.",
                  "", "[Per-input supplemental measurements](../benchmarks/argent-ratchets/prior-argent.json) · [Coverage and scope](../benchmarks/argent-ratchets/COVERAGE.md)", ""])
    lines.extend(archive_table(prior_groups))
    (out / "argent-transfers.md").write_text("\n".join(lines) + "\n")
    original = args.readme.read_text()
    if original.count(START) != 1 or original.count(END) != 1 or original.index(START) >= original.index(END):
        raise ValueError("README must contain one ordered pair of Argent benchmark markers")
    pre, rest = original.split(START)
    _, post = rest.split(END)
    snippet = f"""
## Signed transfers through Argent

![Argent signature profiles ranked by validation gas, with raw steps, signature felts, SNOS transaction steps and whole-block proof times](results/argent-transfers.png)

{source_link}. The figure covers {len(profiles)} distinct account profiles and separates admitted transfers from rejected signatures. {proof_note} [Per-campaign measurements](results/argent-transfers.md) · [Coverage and scope](benchmarks/argent-ratchets/COVERAGE.md) · [Benchmark methods](benchmarks/README.md)

The [archived comparison]({archive_url}/dec08-accepted.png) includes Falcon-512 SHAKE, cached ML-DSA-44, leanXMSS, leanSPHINCS and LMS variants. The [full measurement index]({archive_url}/samples.csv) includes both admitted and rejected configurations.
"""
    args.readme.write_text(pre + START + "\n" + snippet + "\n" + END + post)


if __name__ == "__main__":
    main()
