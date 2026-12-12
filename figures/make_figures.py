"""Plot the ECE 498 measurements. Requires Python 3 and matplotlib."""
import argparse
import json
import re
from datetime import datetime
from pathlib import Path
from statistics import median

import matplotlib.pyplot as plt

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[0]
TRIALS = ROOT / "results/local/performance-20261016T215506Z-af5ce6"
AWS = ROOT / "results/aws"
RESOLVER = "i-0341ebaee4f783a99"

# Edit the poster labels and marker colour here.
MODES = {"plaintext": "Plaintext", "opportunistic": "Opportunistic", "authenticated": "Authenticated"}
WORKLOADS = {"cold": "First lookup", "unique": "New name, warm connections", "cached": "Cached answer"}
POINT_COLOR = "#35688a"
plt.rcParams.update({"font.size": 11, "svg.fonttype": "none",
                     "axes.spines.top": False, "axes.spines.right": False})


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def latency_figure():
    trials = [read_json(p) for p in TRIALS.glob("*-*-*/summary.json")]
    reference = {(r["workload"], r["mode"]): r for r in read_json(TRIALS / "aggregates.json")}
    fig, axes = plt.subplots(1, 3, figsize=(12, 4), layout="constrained")

    for ax, (workload, title) in zip(axes, WORKLOADS.items()):
        for x, mode in enumerate(MODES):
            runs = sorted((r for r in trials if r["workload"] == workload and r["mode"] == mode),
                          key=lambda r: r["repeat"])
            values = [r["queries"]["success_p50_ms"] for r in runs]
            group = reference[workload, mode]
            if len(values) != group["repeats"] or abs(median(values) - group["p50_ms"]) > 1e-6:
                raise ValueError(f"Trial data do not match the archived summary for {workload}/{mode}")

            # Spread the repetitions horizontally by a fixed amount to reveal overlapping points.
            positions = [x + 0.30 * (i / (len(values) - 1) - 0.5) for i in range(len(values))]
            ax.scatter(positions, values, s=28, color=POINT_COLOR, label="Trial" if x == 0 else None)
            ax.hlines(median(values), x - 0.21, x + 0.21, color="black", linewidth=2,
                      label="Median" if x == 0 else None)

        counts = {reference[workload, mode]["repeats"] for mode in MODES}
        if len(counts) != 1:
            raise ValueError(f"Trial counts differ across modes for {workload}")
        ax.set_title(f"{title}\n{counts.pop()} trials per mode", fontsize=12)
        ax.set_xticks(range(len(MODES)), MODES.values(), rotation=22, ha="right")
        ax.set_xlim(-0.5, len(MODES) - 0.5)
        ax.set_ylim(0, 26 if workload == "cold" else 3)
        ax.set_ylabel("Latency (ms)")
    axes[-1].legend(loc="upper right", frameon=False)
    fig.suptitle("DNS lookup latency in the local DoT benchmark")
    return fig


def grouped_latency_figure():
    rows = read_json(TRIALS / "aggregates.json")
    medians = {(r["workload"], r["mode"]): r["p50_ms"] for r in rows}
    fig, ax = plt.subplots(figsize=(9, 4.6), layout="constrained")
    width = 0.24
    for offset, (mode, color) in enumerate(zip(MODES, ["#a6a6a6", "#6798b4", "#005d65"])):
        positions = [i + (offset - 1) * width for i in range(len(WORKLOADS))]
        values = [medians[workload, mode] for workload in WORKLOADS]
        bars = ax.bar(positions, values, width, color=color, label=MODES[mode])
        ax.bar_label(bars, fmt="%.2f", padding=3)
    ax.set_xticks(range(len(WORKLOADS)), ["Cold first lookup", "Warm new name", "Cached answer"])
    ax.set_ylim(0, max(medians.values()) * 1.22)
    ax.set_ylabel("Median lookup latency (ms)")
    ax.set_title("DNS lookup latency in the local DoT benchmark")
    ax.legend(frameon=False)
    return fig


def handoff_events(journal):
    # The preceding NS query also contacts the backup. Measure only the uncached A lookup.
    lines = journal.split("querying: after.lab.test. A\n", 1)[1].splitlines()
    attempts = []
    for line in lines:
        stamp = datetime.fromisoformat(line.split()[0].replace("Z", "+00:00"))
        attempt = re.search(r"setting retry_interval .* ip=(\S+)", line)
        if attempt:
            attempts.append((stamp, attempt[1]))
        response = re.search(r"response:(ServFail|NoError)\b", line)
        if response:
            start = attempts[0][0]
            elapsed = [(t - start).total_seconds() for t, _ in attempts]
            return [ip for _, ip in attempts], elapsed, (stamp - start).total_seconds(), response[1]
    raise ValueError("No final A-query response in the handoff journal")


def failover_figure():
    original = read_json(AWS / "aws-failover-20261204-diagnosis/diagnosis.json")
    old = handoff_events(original["records"]["timed"]["StandardOutputContent"])
    journal = AWS / "aws-failover-retry-budget-20261204/resolver.log"
    new = handoff_events(journal.read_text(encoding="utf-8-sig"))
    primary, backup = "10.49.1.53", "10.49.1.54"
    if old[0] != [primary] or new[0] != [primary, backup] or (old[3], new[3]) != ("ServFail", "NoError"):
        raise ValueError("The handoff events differ from the recorded failover scenario")

    fig, ax = plt.subplots(figsize=(8.8, 3.7), layout="constrained")
    timeout, retry, answer = old[2], new[1][1], new[2]
    teal, rust, grey = "#00685e", "#9a452b", "#687781"
    ax.axvline(5, color="0.72", ls=":", lw=1.4)
    for y, end in [(1, timeout), (0, retry)]:
        ax.hlines(y, 0, end, color=grey, lw=2.6)
        ax.scatter(0, y, s=38, facecolor="white", edgecolor=grey, zorder=3)
    ax.scatter(timeout, 1, color=rust, marker="X", s=85, zorder=3)
    ax.annotate("SERVFAIL at the 5 s deadline", (timeout, 1), xytext=(0, 12),
                textcoords="offset points", ha="right", color=rust, weight="semibold")

    # Retry and response are only milliseconds apart. Label their measured separation at true scale.
    ax.hlines(0, retry, answer, color=teal, lw=3)
    ax.scatter(answer, 0, s=65, color=teal, zorder=3)
    ax.annotate(f"Backup selected at {retry:.3f} s\nAnswer logged {(answer-retry)*1000:.1f} ms later",
                (answer, 0), xytext=(12, 2), textcoords="offset points",
                va="center", color=teal, weight="semibold")
    ax.set(yticks=[1, 0], yticklabels=["Original", "Patched"], xticks=range(6),
           xlim=(-0.10, 5.2), ylim=(-0.5, 1.65),
           xlabel="Seconds since Hickory selected the offline primary for the A query")
    ax.spines["left"].set_visible(False)
    ax.tick_params(axis="y", length=0)
    ax.set_title("Authenticated DoQ failover with the primary offline", loc="left", weight="semibold")
    return fig


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=HERE, help="Output directory")
    chart = parser.add_mutually_exclusive_group()
    chart.add_argument("--grouped", action="store_true", help="Export the poster's grouped latency chart only")
    chart.add_argument("--failover", action="store_true", help="Export the AWS retry timeline only")
    args = parser.parse_args()
    out = args.out
    out.mkdir(parents=True, exist_ok=True)
    figures = [("dns-latency", latency_figure), ("doq-failover", failover_figure)]
    if args.grouped:
        figures = [("dns-latency-grouped", grouped_latency_figure)]
    elif args.failover:
        figures = [("doq-failover-timeline", failover_figure)]
    for stem, make in figures:
        fig = make()
        for ext in ("svg", "png"):
            path = out / f"{stem}.{ext}"
            fig.savefig(path, dpi=320)
            print(path)
        plt.close(fig)

