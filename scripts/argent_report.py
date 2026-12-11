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

import matplotlib
matplotlib.use("Agg")
from matplotlib import pyplot as plt
from matplotlib.lines import Line2D

ROOT = Path(__file__).resolve().parents[1]
LABELS = {"argent": "Argent · Stark ECDSA", "wots-ratchet": "BLAKE2s / WOTS+C", "lms-ground": "LMS ground · cap 65"}
COLORS = {"argent": "#657483", "wots-ratchet": "#007a69", "lms-ground": "#007a69"}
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


def chart(run, proof, source, proof_source, history, replayed, path):
    """Draw four independent linear scales with the unchanged Argent control in gray."""
    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10, "text.color": "#20353c"})
    fig, panels = plt.subplots(2, 2, figsize=(13.3, 10.3), facecolor="#fafbf8")
    fig.subplots_adjust(left=.137, right=.94, bottom=.41, top=.8, hspace=1.15, wspace=.7)
    fig.text(.04, .956, "ARGENTACCOUNT 0.5.0   /   SIGNED STRK TRANSFERS", color="#007a69", weight="bold")
    fig.text(.04, .905, "Two hash-based ratchets against unchanged Argent", fontsize=23, weight="bold")
    fig.text(.04, .862, f"Three one-base-unit transfers per account   ·   {source}", color="#50666b")
    for ax, (field, title, unit) in zip(panels.flat, METRICS):
        data = proof if field == "proof_seconds" else run
        ax.set_facecolor("#fafbf8")
        ax.set_title(title, loc="left", fontsize=14, weight="bold", pad=22)
        subtitle = unit
        if field == "proof_seconds" and proof_source:
            subtitle = f"Median seconds · {proof_source}"
        ax.text(0, 1.06, subtitle, transform=ax.transAxes, fontsize=8, color="#52666a")
        ax.spines[:].set_visible(False)
        if not data:
            ax.text(0, .48, "No verified proof timing recorded", transform=ax.transAxes, color="#52666a")
            ax.set_xticks([])
            ax.set_yticks([])
            continue
        keys = list(LABELS)
        values = [measurement(data[key], field) for key in keys]
        right_edges = [max(row[field] for row in data[key]) if field == "proof_seconds" else value
                       for key, value in zip(keys, values)]
        max_value = max(right_edges)
        ax.set_yticks(range(len(keys)), list(LABELS.values()), fontsize=8.5)
        ax.set_ylim(2.5, -.5)
        ax.set_xlim(0, max_value * 1.48)
        ax.set_xticks([])
        ax.tick_params(axis="y", length=0, pad=5)
        ax.axvline(0, color="#c7d2cf", lw=1)
        for idx, (key, value) in enumerate(zip(keys, values)):
            ax.barh(idx, value, height=.28, color=COLORS[key])
            if field == "proof_seconds":
                dots = [row[field] for row in data[key]]
                ax.scatter(dots, [idx] * len(dots), s=16, zorder=3, facecolors="white", edgecolors=COLORS[key])
            amount = display(field, value)
            ax.text(max(right_edges[idx], max_value * .004) + max_value * .038, idx,
                    f"{amount}  ({value / values[0]:.2f}×)", va="center", fontsize=8)
    legend = [Line2D([], [], lw=6, color=c, label=l) for c, l in
              [("#657483", "Classical"), ("#007a69", "Hash-based"), ("#6152a4", "Lattice-based")]]
    fig.legend(handles=legend, loc="lower left", bbox_to_anchor=(.035, .332), frameon=False, ncol=3, fontsize=9)
    fig.text(.04, .314, "Ratios use the control in the same panel. Proof dots show individual blocks. Validation excludes execution and fees.",
             fontsize=9, color="#52666a")
    fig.text(.04, .263, "Earlier Argent transfers", fontsize=15, weight="bold")
    history_caption = ("December 8 signed inputs · validation replayed in this run · STWO timings from the December 8 proof campaign"
                       if replayed else "December 8 campaign · separate three-transfer measurements per account")
    fig.text(.04, .238, history_caption, fontsize=9, color="#52666a")
    xs = [.04, .55, .69, .81, .94]
    for i, name in enumerate(["Account", "Sierra gas", "Raw steps", "Felts", "STWO seconds"]):
        fig.text(xs[i], .203, name, fontsize=9, weight="bold", ha="right" if i else "left")
    for i, scheme in enumerate(HISTORY_SCHEMES):
        rows = history["dec08", scheme]
        y = .178 - i * .025
        color = "#657483" if scheme == "argent" else "#6152a4" if scheme in ("falcon-stored", "ml44") else "#007a69"
        fig.text(xs[0], y, rows[0]["display_name"], color=color, fontsize=10)
        for j, field in enumerate(["validation_sierra_gas", "validation_vm_steps", "signature_felts", "stwo_prove_seconds"], 1):
            values = [float(row[field]) for row in rows]
            value = f"{median(values):.2f}" if field == "stwo_prove_seconds" else f"{mean(values):,.0f}"
            fig.text(xs[j], y, value, fontsize=10, ha="right")
    fig.savefig(path, dpi=150, facecolor=fig.get_facecolor())
    plt.close(fig)


def read_archive():
    """Group the pinned archive by campaign and account for the image and full table."""
    groups = defaultdict(list)
    with (ROOT / "benchmarks/argent/results/samples.csv").open(newline="") as f:
        for row in csv.DictReader(f):
            groups[(row["campaign"], row["scheme"])].append(row)
    return groups


def check_history(path, groups):
    """Bind every fresh validation observation in the image's historical panel to its archived transaction."""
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
        raise ValueError("Signed-input replay differs from the December 8 observations shown in the image")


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
    parser.add_argument("--history-replay", type=Path, help="Fresh dual-metering observations for all eighteen signed inputs in the historical panel")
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
        proof_note = "The same campaign generated and verified the nine whole-block STWO proofs."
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
    chart(run, proof, source, proof_source, history, bool(args.history_replay), out / "argent-transfers.png")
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
        lines.extend(["All 18 historical signed inputs displayed in the image were replayed with both metering modes in this run. "
                      "Gas, raw steps and signature length matched the archived observations for each transaction. "
                      "The historical STWO column retains its original timing. [Per-input replay observations](argent-history-replay.json)", ""])
    lines.extend(archive_table(history))
    (out / "argent-transfers.md").write_text("\n".join(lines) + "\n")
    original = args.readme.read_text()
    if original.count(START) != 1 or original.count(END) != 1 or original.index(START) >= original.index(END):
        raise ValueError("README must contain one ordered pair of Argent benchmark markers")
    pre, rest = original.split(START)
    _, post = rest.split(END)
    snippet = f"""
## Signed transfers through Argent

![Gas, raw steps, signature felts and whole-block proof time for the three Argent accounts](results/argent-transfers.png)

{source_link}. {proof_note} [Per-account measurements](results/argent-transfers.md) · [Benchmark methods](benchmarks/README.md)

The [archived comparison]({archive_url}/dec08-accepted.png) includes Falcon-512 SHAKE, cached ML-DSA-44, leanXMSS, leanSPHINCS and LMS variants. The [full measurement index]({archive_url}/samples.csv) includes both admitted and rejected configurations.
"""
    args.readme.write_text(pre + START + "\n" + snippet + "\n" + END + post)


if __name__ == "__main__":
    main()
