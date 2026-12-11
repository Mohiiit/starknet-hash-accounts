"""Select and draw one measured row per Argent signature profile."""
from collections import defaultdict
from dataclasses import dataclass
from math import log10
from statistics import mean, median

import matplotlib
matplotlib.use("Agg")
from matplotlib import pyplot as plt
from matplotlib.patches import Rectangle


@dataclass(frozen=True)
class Profile:
    scheme: str
    name: str
    campaign: str
    accepted: bool
    gas: float
    steps: float | None
    felts: float
    tx_steps: float | None
    proof: float | None


FAMILIES = {
    "Classical control": "#606e7c", "Hash-based": "#007563", "Lattice-based": "#5c50a8",
    "Multivariate": "#a95a24", "Proof-based": "#346a98",
}
CAMPAIGNS = {
    "current": "Current", "dec08": "8 Dec", "dec09": "9 Dec", "dec11-pilot": "Pilot",
    "dec08-hash": "8 Dec¹", "dec08-expansion": "8 Dec¹", "dec08-integrated": "8 Dec¹",
    "dec08-control": "8 Dec¹",
}


def aggregate(rows, field, stat=mean):
    """Leave a missing measurement empty, including an incomplete triplicate."""
    vals = [r.get(field) for r in rows]
    if any(v in ("", None) for v in vals):
        return None
    return stat(float(v) for v in vals)


def select_profiles(run, proof, archive, prior, labels):
    """Prefer the current run, then the matched December 8 matrix, then additional builds."""
    profiles = {}
    for key, rows in run.items():
        timed = proof[key] if proof else rows
        profiles[key] = Profile(key, labels[key], "current", True,
            aggregate(rows, "validation_gas"), aggregate(rows, "validation_steps"),
            aggregate(rows, "signature_felts"), aggregate(timed, "snos_transaction_steps"),
            aggregate(timed, "proof_seconds", median))
    groups = dict(archive)
    for r in prior:
        groups.setdefault((r["campaign"], r["scheme"]), []).append(r)
    order = {key: i for i, key in enumerate(CAMPAIGNS)}
    for (campaign, key), rows in sorted(groups.items(), key=lambda kv: order[kv[0][0]]):
        if key in profiles:
            continue
        outcomes = {r["admission"] for r in rows}
        if len(rows) != 3 or len(outcomes) != 1 or not outcomes <= {"accepted", "rejected"}:
            raise ValueError(f"Expected three consistent admission results for {campaign}/{key}")
        gas, felts = aggregate(rows, "validation_sierra_gas"), aggregate(rows, "signature_felts")
        if gas is None or felts is None:
            raise ValueError(f"Missing validation gas or signature length for {campaign}/{key}")
        profiles[key] = Profile(key, rows[0]["display_name"], campaign, outcomes == {"accepted"},
            gas, aggregate(rows, "validation_vm_steps"), felts, aggregate(rows, "snos_transaction_steps"),
            aggregate(rows, "stwo_prove_seconds", median))
    return profiles


def family(key):
    if key == "argent":
        return "Classical control"
    if key in {"falcon", "falcon-stored", "ml44"}:
        return "Lattice-based"
    if key == "mayo2":
        return "Multivariate"
    if key == "caps":
        return "Proof-based"
    return "Hash-based"


def draw_matrix(profiles, source, proof_source, path):
    """Plot the cost ranking alongside exact validation, encoding and proving measurements."""
    baseline = profiles["argent"]
    admitted = sorted((p for p in profiles.values() if p.accepted and p.scheme != "argent"), key=lambda p: p.gas)
    rejected = sorted((p for p in profiles.values() if not p.accepted), key=lambda p: p.gas)
    # The vertical coordinate is measured in table rows, so labels keep the same physical size.
    height = len(profiles) + 22
    fig = plt.figure(figsize=(16.5, height * .26), facecolor="#fafbf8")
    ax = fig.add_axes([0, 0, 1, 1], xlim=(0, 100), ylim=(height, 0))
    ax.set_axis_off()
    ink, muted, rule = "#18333b", "#4a6268", "#c8d6d3"
    def text(x, y, value, size=9.6, color=ink, weight="normal", ha="left"):
        ax.text(x, y, value, fontsize=size, color=color, fontweight=weight, ha=ha, va="center",
                fontfamily="DejaVu Sans")
    def line(x1, x2, y, color=rule, lw=.65):
        ax.plot([x1,x2], [y,y], color=color, lw=lw, solid_capstyle="butt")
    text(3, .95, "MADARA   /   ARGENTACCOUNT 0.5.0", 10, FAMILIES["Hash-based"], "bold")
    text(97, .95, source, 9.5, muted, ha="right")
    text(3, 2.55, "What does a signature cost in Argent?", 29, ink, "bold")
    text(3, 4.00, f"{len(profiles)} account profiles  ·  One STRK base unit per transfer  ·  Three signed inputs per profile and campaign", 12, muted)

    low = admitted[0]
    cards = [(3, "Lowest gas among admitted candidates", low, f"{low.gas/1e6:.2f}M gas   ·   {low.felts:g} felts"),
             (35, "Fewest felts among admitted candidates", min(admitted, key=lambda p: p.felts), None),
             (67, "Stateless hash-based option", profiles["sp"], None)]
    for x, title, p, amount in cards:
        line(x, x+29.8, 5.1, FAMILIES["Hash-based"], 1.8)
        text(x, 5.95, title, 10, muted, "bold")
        text(x, 7.00, p.name, 14, ink, "bold")
        text(x, 8.10, amount or f"{p.gas/1e6:.2f}M gas   ·   {p.felts:g} felts", 11.3)
    text(3, 9.45, "Family", 9.5, muted, "bold")
    for x, (group, color) in zip([8, 22, 35, 49, 62], FAMILIES.items()):
        ax.scatter(x, 9.45, s=31, color=color, linewidth=0)
        text(x+.9, 9.45, group, 9.4)
    line(3, 97, 10.35)

    # A shared log scale keeps the two-orders-of-magnitude working range and costly rejections legible.
    xmin, xmax = 34.3, 53.8
    def gas_x(millions):
        return xmin + (log10(millions)+1) / 5 * (xmax-xmin)
    cols = [63,73,79.8,89.3,97]
    text(3, 11.2, "Signature / account owner", 10, ink, "bold")
    text(29, 11.2, "Run", 10, ink, "bold", "center")
    text(xmin, 11.02, "Validation gas · log scale", 10, ink, "bold")
    for val, label in [(.1,"0.1M"), (1,"1M"),(10,"10M"),(100,"100M"),(1000,"1B"),(10000,"10B")]:
        text(gas_x(val), 11.91, label, 7.4, muted, ha="center")
    for x, top, bottom in zip(cols, ["Sierra gas","Validation","Signature","SNOS tx","STWO"],
                              ["millions","raw steps","felts","steps","seconds"]):
        text(x, 11.02, top, 10, ink, "bold", "right")
        text(x, 11.89, bottom, 8, muted, ha="right")

    def row(y, p, ix):
        if ix % 2 == 0:
            ax.add_patch(Rectangle((2.35, y-.48),95.4,.96,color="#edf2ef",ec="none",zorder=0))
        color = FAMILIES[family(p.scheme)]
        ax.scatter(3.35, y, s=21, color=color, linewidth=0)
        text(4.25, y, p.name, 9.4, ink, "bold" if p.scheme in {"leaf","wots-ratchet","sp","argent"} else "normal")
        text(29, y, CAMPAIGNS[p.campaign], 8.3, muted, ha="center")
        x = gas_x(p.gas / 1e6)
        line(xmin, xmax, y, "#d8e0dc", .65)
        line(gas_x(baseline.gas/1e6), x, y, color, 2)
        ax.scatter(x, y, s=20, color=color, linewidth=0, zorder=4)
        for col, val, fmt in zip(cols, [p.gas/1e6, p.steps, p.felts, p.tx_steps, p.proof],
                                 [",.3f", ",.0f", ",.0f", ",.0f", ".2f"]):
            text(col, y, format(val, fmt) if val is not None else "—", 9.4,
                 ink if val is not None else muted, ha="right")

    def section(y, label):
        line(3,97,y-.55, "#a8bcb8")
        text(3,y,label,10.7,FAMILIES["Hash-based"],"bold")
    y=13.0
    section(y, "UNCHANGED ARGENT")
    y+=1
    row(y,baseline,0)
    y+=1.45
    section(y, f"ADMITTED   /   {len(admitted)} SIGNATURE PROFILES")
    for ix,p in enumerate(admitted):
        y+=1
        row(y,p,ix)
    y+=1.5
    section(y, f"REJECTED   /   {len(rejected)} SIGNATURE PROFILES")
    for ix,p in enumerate(rejected):
        y+=1
        row(y,p,ix)
    line(3,97,y+.65)
    text(3,y+1.35,"Gas, steps and felts are means. STWO is median wall time for a whole single-transfer block. A dash means the metric was unavailable.",9.5,muted)
    text(3,y+2.25,"Admission follows the node outcome. A 100M gas allowance can reject a signature even when its final debit is lower. Rejected transactions have no block proof.",9.5,muted)
    text(3,y+3.15,"Current = ratchet campaign. 8 Dec / 9 Dec = matched archives. ¹ = earlier build. Pilot = LMS cap 75. Repeats appear in the linked report. Wallet integrations are unaudited.",9.5,muted)
    proof_origin = "unavailable" if not proof_source else proof_source
    text(3,y+4.05,f"Proof source for current rows · {proof_origin}. Compare seconds within a campaign. Leaf requires one-time key state; the measured tree allows 480 transaction signatures.",9.5,muted)
    fig.savefig(path, dpi=160, facecolor=fig.get_facecolor())
    plt.close(fig)
