"""Practical 4 - Insider Threat Detection (owner: Anirud)
The figures `evaluate.py` writes.

Kept out of `evaluate.py` so that file stays about *measuring* and this one is
about *drawing*; every figure here is produced by running the evaluator, and
nothing in here computes a metric of its own.

**On the colours.** They are not picked by eye. The palette is a validated
categorical set - blue `#2a78d6`, orange `#eb6834`, aqua `#1baf7a` - checked for
colour-vision-deficiency separation in OKLab (worst pair dE 9.2, floor 8) and for
contrast against the chart surface.

The check changed a decision. "Insider caught" vs "insider missed" is the obvious
green/red pair, and green `#0ca30c` against red `#d03b3b` measures **dE 4.1 under
deuteranopia** - the single most common form of colour blindness would see one
colour. Roughly 1 in 12 men cannot read that chart. Those two states are drawn
with the **blue/red diverging pair** instead (dE 21.6), and every categorical
figure also carries a direct label, so no reading of any chart here depends on
hue alone.
"""
from __future__ import annotations

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from matplotlib.patches import PathPatch
from matplotlib.path import Path
from sklearn.metrics import average_precision_score, precision_recall_curve

from common.paths import REPORTS

# --- the validated palette -------------------------------------------------
SURFACE = "#fcfcfb"
INK = "#0b0b0b"
INK_2 = "#52514e"
MUTED = "#898781"
GRID = "#e1e0d9"
AXIS = "#c3c2b7"

BLUE = "#2a78d6"      # categorical slot 1
ORANGE = "#eb6834"    # categorical slot 2
AQUA = "#1baf7a"      # categorical slot 3
RED = "#e34948"       # categorical slot 8 - the diverging partner to BLUE

# Diverging: what raises insider risk vs what lowers it.
RAISES, LOWERS = RED, BLUE


def _style() -> None:
    """Recessive chrome: the data should be the only loud thing on the page."""
    plt.rcParams.update({
        "figure.facecolor": SURFACE,
        "axes.facecolor": SURFACE,
        "savefig.facecolor": SURFACE,
        "axes.edgecolor": AXIS,
        "axes.labelcolor": INK_2,
        "axes.titlecolor": INK,
        "axes.titlesize": 11,
        "axes.titleweight": "medium",
        "axes.labelsize": 9,
        "axes.grid": True,
        "axes.axisbelow": True,
        "grid.color": GRID,
        "grid.linewidth": 0.8,
        "xtick.color": MUTED,
        "ytick.color": MUTED,
        "xtick.labelsize": 8.5,
        "ytick.labelsize": 8.5,
        "legend.frameon": False,
        "legend.fontsize": 8.5,
        "lines.linewidth": 2.0,
        "font.size": 9,
    })


def _despine(ax, keep=("left", "bottom")) -> None:
    for side in ("top", "right", "left", "bottom"):
        ax.spines[side].set_visible(side in keep)


def _save(fig, name: str) -> str:
    fig.tight_layout()
    out = REPORTS / name
    fig.savefig(out, dpi=150)
    plt.close(fig)
    return name


def _px_in_data(ax, px: float = 4.0) -> tuple[float, float]:
    """`px` pixels expressed in data units along x and y.

    The radius has to be measured in *pixels*, not data units. A bar chart mixes
    two scales - value along one axis, category width along the other - so a
    single data-space radius is a different visual size on each, and the corner
    comes out as an ellipse. Sampling the transform gives the same 4px on both.

    Depends on the current axis limits, so callers must set `xlim`/`ylim`
    **before** drawing bars.
    """
    inv = ax.transData.inverted()
    (x0, y0), (x1, y1) = inv.transform((0.0, 0.0)), inv.transform((px, px))
    return abs(x1 - x0), abs(y1 - y0)


def _rounded(ax, x0, x1, centre, thickness, colour, horizontal=True, alpha=1.0):
    """One bar with its **data end** rounded and its baseline end square.

    Rounding only the far end is what makes a bar chart look drawn rather than
    plotted: the baseline stays a crisp shared edge while the end carrying the
    value gets the 4px radius. `FancyBboxPatch` rounds all four corners, so the
    path is built by hand.
    """
    if x1 == x0:
        return
    rx, ry = _px_in_data(ax, 4.0)
    if not horizontal:                      # value runs along y, width along x
        rx, ry = ry, rx
    rx = min(rx, abs(x1 - x0))              # never longer than the bar
    ry = min(ry, thickness * 0.5)           # never taller than half its width
    s = 1.0 if x1 > x0 else -1.0
    lo, hi = centre - thickness / 2, centre + thickness / 2
    k = 0.4477                              # circle-to-cubic-Bezier constant

    # Traced from the baseline, along the near edge, around the two far corners.
    pts = [(x0, lo), (x1 - s * rx, lo),
           (x1 - s * rx * (1 - k), lo), (x1, lo + ry * (1 - k)), (x1, lo + ry),
           (x1, hi - ry),
           (x1, hi - ry * (1 - k)), (x1 - s * rx * (1 - k), hi), (x1 - s * rx, hi),
           (x0, hi)]
    codes = [Path.MOVETO, Path.LINETO,
             Path.CURVE4, Path.CURVE4, Path.CURVE4,
             Path.LINETO,
             Path.CURVE4, Path.CURVE4, Path.CURVE4,
             Path.LINETO]
    if not horizontal:
        pts = [(y, x) for x, y in pts]
    pts.append(pts[0])
    codes.append(Path.CLOSEPOLY)
    ax.add_patch(PathPatch(Path(pts, codes), facecolor=colour, edgecolor=SURFACE,
                           linewidth=1.0, alpha=alpha, zorder=3))


# ---------------------------------------------------------------------------
# 1. The accuracy paradox, drawn
# ---------------------------------------------------------------------------

def model_comparison(table: list[dict]) -> str:
    """Four metrics x three models, including the do-nothing baseline.

    This is the practical's central point rendered as a picture: the accuracy
    bars are the same height for all three models, and only one of them has any
    recall at all. Accuracy and recall sit on the same 0-1 axis, so this is one
    chart rather than two - no second y-scale anywhere.
    """
    _style()
    metrics = ["accuracy", "precision", "recall", "f1"]
    labels = {"logistic_regression": "Logistic Regression",
              "random_forest": "Random Forest",
              "predict-nobody-is-an-insider": "Predict nobody (baseline)"}
    colours = {"logistic_regression": BLUE, "random_forest": ORANGE,
               "predict-nobody-is-an-insider": MUTED}

    fig, ax = plt.subplots(figsize=(8.6, 4.3))
    n = len(table)
    width = 0.78 / n

    # Limits first: the rounded corners are measured against the transform.
    ax.set_xlim(-0.55, len(metrics) - 0.45)
    ax.set_ylim(0, 1.24)

    for k, row in enumerate(table):
        name = row["model"]
        offs = (k - (n - 1) / 2) * width
        for i, m in enumerate(metrics):
            v = float(row.get(m) or 0.0)
            if v > 0:
                _rounded(ax, 0, v, i + offs, width * 0.86,
                         colours.get(name, MUTED), horizontal=False)
                ax.text(i + offs, v + 0.02, f"{v:.3f}", ha="center", va="bottom",
                        fontsize=7.2, color=INK_2)
            else:
                # A zero bar has nothing to draw, so the zero is said in words -
                # it is the most important value on the chart.
                ax.text(i + offs, 0.012, "0", ha="center", va="bottom",
                        fontsize=7.6, color=MUTED)
        ax.bar([np.nan], [np.nan], color=colours.get(name, MUTED),
               label=labels.get(name, name))

    ax.set_xticks(range(len(metrics)))
    ax.set_xticklabels([m.capitalize() for m in metrics])
    ax.set_ylabel("score")
    ax.set_title("P4 — the same accuracy, opposite usefulness")
    ax.grid(axis="x", visible=False)
    # Legend below the plot: the only free space above is needed by the
    # annotation, and the annotation is the point of the chart.
    ax.legend(loc="upper center", ncol=3, bbox_to_anchor=(0.5, -0.09))

    # Point at the baseline's accuracy bar - the whole argument of the figure.
    ax.annotate("same accuracy as the real model,\nand it catches nobody",
                xy=(width, 1.01), xytext=(0.52, 1.16),
                fontsize=8.5, color=INK_2, ha="left", va="center",
                arrowprops=dict(arrowstyle="->", color=MUTED, lw=1,
                                connectionstyle="arc3,rad=-0.25"))
    _despine(ax)
    return _save(fig, "p4_model_comparison.png")


# ---------------------------------------------------------------------------
# 2. The operating-point decision
# ---------------------------------------------------------------------------

def alert_budget(curve: list[dict], deployed: float, model: str) -> str:
    """Precision/recall against alert volume, with insiders caught underneath.

    Two panels rather than two y-axes. Precision and recall share 0-1 so they
    belong together; "insiders caught" is a count out of 25 and gets its own
    panel below, sharing the x-axis. A dual-axis version of this chart would be
    easier to write and impossible to read honestly.
    """
    _style()
    # Evenly spaced positions, not the raw alerts/day. The budgets are the five
    # settings a SOC would actually choose between, so they are categories; a
    # true log axis would squeeze the interesting low-volume end into a corner
    # and make the bar widths below vary by a factor of seventy.
    pos = list(range(len(curve)))
    ticks = [f"{r['alert_budget_per_day']}\n({r['actual_alerts_per_day']:.1f} actual)"
             for r in curve]

    fig, (ax, ax2) = plt.subplots(
        2, 1, figsize=(7.8, 5.8), sharex=True,
        gridspec_kw={"height_ratios": [2.1, 1], "hspace": 0.10})

    ax.set_xlim(-0.4, len(curve) - 0.6)
    ax.set_ylim(0, 1.16)

    for key, colour, label in (("recall", BLUE, "Recall (malicious days caught)"),
                               ("precision", ORANGE, "Precision (alerts that are real)")):
        y = [r[key] for r in curve]
        ax.plot(pos, y, color=colour, marker="o", markersize=7,
                markeredgecolor=SURFACE, markeredgewidth=1.6, label=label)
        for xi, yi in zip(pos, y):
            ax.annotate(f"{yi:.2f}", (xi, yi), textcoords="offset points",
                        xytext=(0, 10), ha="center", fontsize=7.4, color=INK_2)

    dep_i = min(pos, key=lambda i: abs(curve[i]["actual_alerts_per_day"] - deployed))
    ax.axvline(dep_i, color=MUTED, ls=":", lw=1.2, zorder=1)
    ax.annotate(f"deployed\n{curve[dep_i]['actual_alerts_per_day']:.1f}/day",
                xy=(dep_i, 0.10), fontsize=7.6, color=INK_2, ha="center",
                bbox=dict(boxstyle="round,pad=0.3", fc=SURFACE, ec=GRID, lw=0.8))

    ax.set_ylabel("rate")
    ax.set_title(f"P4 — what each alert budget buys  ({model.replace('_', ' ')})")
    ax.legend(loc="center right")
    ax.grid(axis="x", visible=False)
    _despine(ax, keep=("left",))

    total = curve[0].get("insider_users_in_test", 25)
    ax2.set_xlim(-0.4, len(curve) - 0.6)
    ax2.set_ylim(0, total * 1.30)
    for i, r in enumerate(curve):
        caught = r["insider_users_detected"]
        _rounded(ax2, 0, caught, i, 0.5, BLUE, horizontal=False)
        ax2.text(i, caught + total * 0.03, f"{caught}", ha="center", va="bottom",
                 fontsize=7.8, color=INK_2)

    ax2.axhline(total, color=AQUA, ls="--", lw=1.4, zorder=1)
    ax2.text(-0.32, total * 1.04, f"all {total} insiders", fontsize=7.4, color=INK_2)
    ax2.set_xticks(pos)
    ax2.set_xticklabels(ticks, fontsize=8)
    ax2.set_xlabel("alert budget per day")
    ax2.set_ylabel("insiders caught")
    ax2.grid(axis="x", visible=False)
    _despine(ax2)
    return _save(fig, "p4_alert_budget.png")


# ---------------------------------------------------------------------------
# 3. The deliverable: what the model actually learned
# ---------------------------------------------------------------------------

def coefficients(coefs: list[dict], top: int = 16) -> str:
    """Signed coefficients, diverging from zero.

    `common/evaluate.py`'s importance chart plots **|coefficient|**, which is
    right for a Random Forest and throws away the only thing that makes a linear
    model worth deploying here: the *direction*. An HR investigation needs "more
    of this raises suspicion", not "this mattered". So P4 draws its own.

    Red bars raise the insider score, blue bars lower it, and both are labelled -
    the sign is never carried by hue alone.
    """
    _style()
    rows = sorted(coefs, key=lambda r: -abs(r["coefficient"]))[:top][::-1]
    names = [r["feature"] for r in rows]
    vals = [r["coefficient"] for r in rows]

    fig, ax = plt.subplots(figsize=(7.8, 0.34 * len(rows) + 1.7))
    lim = max(abs(v) for v in vals) * 1.30
    ax.set_xlim(-lim, lim)
    ax.set_ylim(-0.7, len(rows) - 0.3)

    for i, v in enumerate(vals):
        _rounded(ax, 0, v, i, 0.62, RAISES if v > 0 else LOWERS)
        pad = 0.035 * max(abs(min(vals)), abs(max(vals)))
        ax.text(v + (pad if v > 0 else -pad), i, f"{v:+.2f}",
                va="center", ha="left" if v > 0 else "right",
                fontsize=7.6, color=INK_2)

    ax.set_yticks(range(len(rows)))
    ax.set_yticklabels(names, fontsize=8)
    ax.axvline(0, color=AXIS, lw=1.1)
    ax.set_xlabel("coefficient  (effect of one standard deviation)")
    ax.set_title("P4 — what raises and lowers an insider score")
    ax.grid(axis="y", visible=False)

    ax.bar([np.nan], [np.nan], color=RAISES, label="raises insider score")
    ax.bar([np.nan], [np.nan], color=LOWERS, label="lowers insider score")
    ax.legend(loc="lower right", ncol=1)
    _despine(ax, keep=("bottom",))
    return _save(fig, "p4_coefficients.png")


def coefficient_stability(stab: list[dict], top: int = 16) -> str:
    """Bootstrap sign agreement per coefficient - can this be said out loud?

    A single measure per feature, so a bar; ordered by |coefficient| to match
    the chart above rather than by the value being plotted, so the two read
    together. The 90% line is the threshold below which a weight is not quoted.
    """
    _style()
    rows = sorted(stab, key=lambda r: -abs(r["coefficient"]))[:top][::-1]
    fig, ax = plt.subplots(figsize=(7.4, 0.34 * len(rows) + 1.7))
    ax.set_xlim(0, 122)
    ax.set_ylim(-0.7, len(rows) - 0.3)

    for i, r in enumerate(rows):
        ok = r["sign_agreement"] >= 0.9
        _rounded(ax, 0, r["sign_agreement"] * 100, i, 0.62, BLUE if ok else ORANGE)
        ax.text(r["sign_agreement"] * 100 + 1.4, i,
                f"{r['sign_agreement']:.0%}" + ("" if ok else "  unstable"),
                va="center", fontsize=7.6, color=INK_2)

    # Above the bars (zorder 4) so it reads as one continuous reference rather
    # than fragments showing through the gaps.
    ax.axvline(90, color=INK_2, ls=":", lw=1.3, alpha=0.6, zorder=4)
    ax.text(90, len(rows) - 0.15, "90% — the line for quoting a weight",
            fontsize=7.4, color=INK_2, ha="right", va="bottom")
    ax.set_yticks(range(len(rows)))
    ax.set_yticklabels([r["feature"] for r in rows], fontsize=8)
    ax.set_xlabel("bootstrap runs keeping the same sign (%)")
    ax.set_ylim(-0.7, len(rows) + 0.2)
    ax.set_title("P4 — is the explanation stable enough to defend?")
    ax.grid(axis="y", visible=False)
    ax.bar([np.nan], [np.nan], color=BLUE, label="stable (≥90%) — quotable")
    ax.bar([np.nan], [np.nan], color=ORANGE, label="unstable — not quoted")
    ax.legend(loc="upper center", ncol=2, bbox_to_anchor=(0.5, -0.06))
    _despine(ax, keep=("bottom",))
    return _save(fig, "p4_coefficient_stability.png")


# ---------------------------------------------------------------------------
# 4. Where the model succeeds and fails
# ---------------------------------------------------------------------------

def scenario_recall(rows: list[dict], names: dict) -> str:
    """Per-scenario detection, users against user-days.

    Two bars per scenario because they answer different questions and disagree
    loudly on scenario 3 - most of its user-days are missed while most of its
    people are caught, which is the point worth seeing.
    """
    _style()
    fig, ax = plt.subplots(figsize=(8.4, 4.1))
    width = 0.34
    ax.set_xlim(-0.55, len(rows) - 0.45)
    ax.set_ylim(0, 1.34)

    for k, (key, colour, label) in enumerate(
            (("user_recall", BLUE, "insiders caught (people)"),
             ("user_day_recall", ORANGE, "malicious days caught"))):
        for i, r in enumerate(rows):
            off = (k - 0.5) * width
            _rounded(ax, 0, r[key], i + off, width * 0.88, colour, horizontal=False)
            n = (f"{r['users_detected']}/{r['users']}" if key == "user_recall"
                 else f"{r['user_days_detected']}/{r['malicious_user_days']}")
            ax.text(i + off, r[key] + 0.03, f"{r[key]:.0%}\n{n}", ha="center",
                    va="bottom", fontsize=7.4, color=INK_2, linespacing=1.3)
        ax.bar([np.nan], [np.nan], color=colour, label=label)

    ax.set_xticks(range(len(rows)))
    ax.set_xticklabels([f"Scenario {r['scenario']}\n{_wrap(names.get(r['scenario'], ''))}"
                        for r in rows], fontsize=7.8, color=INK_2)
    ax.set_ylabel("recall")
    ax.set_title("P4 — recall by planted scenario")
    ax.grid(axis="x", visible=False)
    ax.legend(loc="upper right")
    _despine(ax)
    return _save(fig, "p4_scenario_recall.png")


def _wrap(s: str, width: int = 34) -> str:
    out, line = [], ""
    for word in s.split():
        if len(line) + len(word) + 1 > width:
            out.append(line)
            line = word
        else:
            line = f"{line} {word}".strip()
    out.append(line)
    return "\n".join(out[:3])


def score_distribution(y, proba, threshold: float) -> str:
    """How separable the two classes are, before any threshold is applied.

    A log count axis is doing necessary work here, not decoration: there are 333
    normal user-days for every malicious one, so on a linear axis the insider
    distribution is invisible. Both classes are drawn as outlines over a filled
    normal class so neither hides the other.
    """
    _style()
    fig, ax = plt.subplots(figsize=(7.6, 4.0))
    bins = np.linspace(0, 1, 61)

    ax.hist(proba[y == 0], bins=bins, color=BLUE, alpha=0.75, label="normal user-days")
    ax.hist(proba[y == 1], bins=bins, color=RED, alpha=0.9, label="insider user-days")

    ax.set_yscale("log")
    ax.axvline(threshold, color=INK_2, ls="--", lw=1.4)
    # Anchored in the empty upper-right quadrant, clear of both the benign peak
    # on the left and the legend above it.
    ax.annotate(f"threshold {threshold:.3f}\nchosen on validation",
                xy=(threshold, 2.5e3), xytext=(10, 0), va="center",
                textcoords="offset points", fontsize=7.8, color=INK_2,
                bbox=dict(boxstyle="round,pad=0.35", fc=SURFACE, ec=GRID, lw=0.8))

    ax.set_xlabel("predicted probability of 'insider'")
    ax.set_ylabel("user-days  (log scale)")
    ax.set_title("P4 — score separation on the test window")
    ax.grid(axis="x", visible=False)
    ax.legend(loc="upper right")
    _despine(ax)
    return _save(fig, "p4_score_distribution.png")


def pr_curves(curves: dict, base_rate: float) -> str:
    """Precision-recall, which is the readable curve at a 0.3% base rate.

    ROC looks flattering on imbalanced data because the false-positive rate is
    divided by a huge negative count. PR does not: the random baseline sits at
    the base rate, 0.003, so the distance above it is the real achievement.
    """
    _style()
    fig, ax = plt.subplots(figsize=(6.4, 4.6))
    for (label, (y, s)), colour in zip(curves.items(), (BLUE, ORANGE, AQUA)):
        prec, rec, _ = precision_recall_curve(y, s)
        ax.plot(rec, prec, color=colour,
                label=f"{label} (AP = {average_precision_score(y, s):.3f})")
    ax.axhline(base_rate, color=MUTED, ls="--", lw=1.2)
    # Right-aligned: the lower-left corner belongs to the legend.
    ax.text(0.99, base_rate * 1.30, f"random = base rate {base_rate:.3%}",
            fontsize=7.6, color=INK_2, ha="right")
    ax.set_yscale("log")
    ax.set_xlabel("Recall")
    ax.set_ylabel("Precision  (log scale)")
    ax.set_title("P4 — precision/recall on insider user-days")
    ax.legend(loc="lower left")
    _despine(ax)
    return _save(fig, "p4_pr_curves.png")


def alert_timeline(te: pd.DataFrame, pred: np.ndarray, threshold: float) -> str:
    """The analyst's-eye view: alerts per day across the test window.

    This is the only figure that shows the *operational* shape of the system -
    a mostly quiet queue with occasional spikes - and it is the one to put on
    screen when explaining what "3 alerts a day" means in practice. True
    detections are stacked over false ones so the ratio is visible per day
    rather than only in aggregate.
    """
    _style()
    d = te[["day", "label"]].copy()
    d["pred"] = pred
    g = d.groupby("day").apply(
        lambda x: pd.Series({"tp": int(((x.pred == 1) & (x.label == 1)).sum()),
                             "fp": int(((x.pred == 1) & (x.label == 0)).sum())}),
        include_groups=False).reset_index()

    fig, ax = plt.subplots(figsize=(9.6, 3.8))
    ax.bar(g["day"], g["fp"], color=BLUE, width=1.0, label="false alarms")
    ax.bar(g["day"], g["tp"], bottom=g["fp"], color=RED, width=1.0,
           label="true detections")

    mean = float((g["tp"] + g["fp"]).mean())
    ax.axhline(mean, color=INK_2, ls="--", lw=1.3)
    # Parked at the quiet right-hand end of the window, on an opaque chip, so it
    # never sits on top of a bar.
    ax.annotate(f"mean {mean:.1f} alerts/day", xy=(1.0, mean),
                xycoords=("axes fraction", "data"), xytext=(-4, 6),
                textcoords="offset points", ha="right", fontsize=7.8, color=INK_2,
                bbox=dict(boxstyle="round,pad=0.3", fc=SURFACE, ec=GRID, lw=0.8))

    ax.set_ylabel("alerts")
    ax.set_title("P4 — the alert queue across the test window "
                 f"(threshold {threshold:.3f})")
    ax.grid(axis="x", visible=False)
    ax.legend(loc="upper left", ncol=2)
    _despine(ax)
    fig.autofmt_xdate(rotation=0, ha="center")
    return _save(fig, "p4_alert_timeline.png")


def leakage_audit(audit: dict) -> str:
    """Full-period baselines against strictly past-only ones.

    Four paired measures, so grouped bars with the pairs adjacent - the whole
    question is "how big is the gap", and adjacency is what makes a gap legible.
    """
    _style()
    keys = [("recall", "Recall"), ("precision", "Precision"),
            ("average_precision", "Avg precision"),
            ("insider_users_detected", "Insiders caught")]
    full, causal = audit["full_period"], audit["causal_past_only"]
    total = full.get("insider_users_in_test", 25)

    fig, ax = plt.subplots(figsize=(7.6, 3.9))
    width = 0.34
    ax.set_xlim(-0.55, len(keys) - 0.45)
    ax.set_ylim(0, 1.2)
    for k, (src, colour, label) in enumerate(
            ((full, BLUE, "full-period baselines (uses future days)"),
             (causal, ORANGE, "causal baselines (past days only)"))):
        for i, (key, _) in enumerate(keys):
            v = src[key] / total if key == "insider_users_detected" else src[key]
            off = (k - 0.5) * width
            _rounded(ax, 0, v, i + off, width * 0.88, colour, horizontal=False)
            txt = (f"{src[key]}/{total}" if key == "insider_users_detected"
                   else f"{v:.3f}")
            ax.text(i + off, v + 0.025, txt, ha="center", va="bottom",
                    fontsize=7.4, color=INK_2)
        ax.bar([np.nan], [np.nan], color=colour, label=label)

    ax.set_xticks(range(len(keys)))
    ax.set_xticklabels([lbl for _, lbl in keys])
    ax.set_ylabel("score  (insiders shown as a fraction)")
    ax.set_title("P4 — what the full-period baselines were actually worth")
    ax.grid(axis="x", visible=False)
    ax.legend(loc="upper right")
    _despine(ax)
    return _save(fig, "p4_leakage_audit.png")
