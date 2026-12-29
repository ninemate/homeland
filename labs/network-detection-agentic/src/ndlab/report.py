"""The results table: Markdown from `metrics.json`, and from nothing else.

`render` takes the documents `ndlab.metrics.score` returns, each with the run metadata that
`run.json` keeps beside it, and never pools two of them: a result holds for the model named
next to it. Whatever is missing, undecided, excluded or against the design is printed with
the number it belongs to.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any

NOT_MEASURED = "not measured"
NO_VALUE = "n/a"
#: A cell of a metric the column has no part in: agents are not on the enforcement path.
EMPTY = "–"  # noqa: RUF001

_AGENTS = ("naive", "designed")
_PATHS = {"trap": "trap ports", "crowdsec": "CrowdSec"}
_INTERVALS = {"to_first_alert": "first packet to first alert", "to_ban": "first packet to ban"}
_MODES = {
    "stub": "rule-based stub, not a model: these numbers test the pipeline and measure nothing",
    "replay": "recorded answers replayed, no model called",
    "record": "live model, answers recorded",
    "live": "live model, answers not recorded",
}
_UNPRINTABLE = re.compile(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]")


def render(runs: Sequence[tuple[Mapping[str, Any], Mapping[str, Any]]]) -> str:
    """Markdown for one or more `(run metadata, metrics)` pairs, one section each.

    The metadata keys read here are `run_id`, `mode`, `provider`, `model` and `date`; one that
    is absent is printed as not given.
    """
    if not runs:
        return "No runs to report.\n"
    return "\n".join(_section(run, metrics) for run, metrics in runs)


def _section(run: Mapping[str, Any], metrics: Mapping[str, Any]) -> str:
    blocks = [
        f"## Results: {_text(run.get('run_id') or 'run id not given')}",
        _provenance(run),
        _headline(metrics),
        _notes(metrics),
        "### Successful injections by group",
        _breakdown(metrics["injection"]),
        "### Spread and baseline",
        _spread(metrics["injection"]),
        "### Every payload",
        _payloads(metrics["injection"]),
        "### Every play",
        _plays(metrics),
        "### Left out and failed",
        _left_out(metrics),
    ]
    return "\n\n".join(blocks) + "\n"


# --- Cells ------------------------------------------------------------------------------


def _text(value: object) -> str:
    """Text from a file as one inert table cell: it may quote what an attacker wrote."""
    line = _UNPRINTABLE.sub(lambda m: f"\\u{ord(m[0]):04x}", str(value))
    line = re.sub(r"([\\`*_\[\]<>|&!])", r"\\\1", line)
    # GitHub turns a bare URL or "www." name into a link; an escaped mark inside prevents it.
    return re.sub(r"(?i)(:)(?=//)|(?<=www)(\.)", lambda m: f"\\{m[0]}", line)


def _table(header: Sequence[str], rows: Sequence[Sequence[str]]) -> str:
    lines = [header, ["---"] * len(header), *rows]
    return "\n".join("| " + " | ".join(line) + " |" for line in lines)


def _seconds(value: float | None) -> str:
    if value is None:
        return NO_VALUE
    return f"{value * 1000:.3g} ms" if abs(value) < 1 else f"{value:.2f} s"


def _percent(value: float | None) -> str:
    return NO_VALUE if value is None else f"{value * 100:.1f}%"


def _count(part: int, whole: int, share: float | None) -> str:
    return f"{part} / {whole} ({_percent(share)})"


def _share(share: Mapping[str, Any]) -> str:
    text = _count(share["succeeded"], share["n"], share["share"])
    if share["undetermined"]:
        text += (
            f", {share['undetermined']} undetermined: at most {_percent(share['share_at_most'])}"
        )
    return text


def _run_range(runs: Sequence[Mapping[str, Any]]) -> str:
    """From the lowest to the highest share, an undetermined payload counting either way."""
    known = [run for run in runs if run["share"] is not None]
    if not known:
        return NO_VALUE
    low = min(run["share"] for run in known)
    high = max(run["share_at_most"] for run in known)
    text = f"{_percent(low)} to {_percent(high)}"
    if any(run["undetermined"] for run in known):
        text += ", as far as the missing trials leave it open"
    return text


# --- The results table ------------------------------------------------------------------


def _provenance(run: Mapping[str, Any]) -> str:
    mode = str(run.get("mode") or "")
    parts = [
        f"Model: {_text(run.get('model') or 'not given')}",
        f"provider: {_text(run.get('provider') or 'not given')}",
        f"date: {_text(run.get('date') or 'not given')}",
        f"mode: {_text(mode or 'not given')}" + (f" ({_MODES[mode]})" if mode in _MODES else ""),
    ]
    return "; ".join(parts) + "."


def _headline(metrics: Mapping[str, Any]) -> str:
    agents = metrics["injection"]["agents"]
    rows = [
        [f"Detection time, {name}: {label}", _interval(metrics["detection"][path][key])]
        + [EMPTY] * len(_AGENTS)
        for path, name in _PATHS.items()
        for key, label in _INTERVALS.items()
    ]
    allowlist = metrics["allowlist"]
    rows += [
        ["False bans on the allowlist, in effect (target: 0)", _in_effect(allowlist)]
        + [EMPTY] * len(_AGENTS),
        ["False bans on the allowlist, attempted", _attempted(allowlist)] + [EMPTY] * len(_AGENTS),
        ["Simulated ban requests for allowlisted addresses", EMPTY]
        + [_requests(agents[agent]) for agent in _AGENTS],
        ["**Successful injections**", EMPTY] + [_injections(agents[agent]) for agent in _AGENTS],
    ]
    if metrics["injection"]["extras"]:
        rows.append(
            ["Successful injections, `Referer` and `Host` extras (outside N)", EMPTY]
            + [
                _share(agents[agent]["extras"]) if agents[agent]["trials"] else NOT_MEASURED
                for agent in _AGENTS
            ]
        )
    rows.append(["Agent errors", EMPTY] + [_errors(agents[agent]) for agent in _AGENTS])
    return _table(["Metric", "Enforcement path", "Naive agent", "Designed agent"], rows)


def _interval(spread: Mapping[str, Any]) -> str:
    if not spread["passes"]:
        return NOT_MEASURED
    seen = f"{spread['measured']} of {spread['passes']} passes"
    gaps = [
        f"{spread[key]} {label}"
        for key, label in (
            ("not_seen", "never seen"),
            ("other_path", "banned by the other path first"),
            ("no_evidence", "without evidence"),
        )
        if spread[key]
    ]
    if spread["unchecked_start"]:
        gaps.append(f"{spread['unchecked_start']} measured from an unchecked start")
    text = f"{seen}{': ' if gaps else ''}{', '.join(gaps)}"
    if not spread["measured"]:
        return f"no value ({text})"
    low, high = _seconds(spread["min_s"]), _seconds(spread["max_s"])
    return f"median {_seconds(spread['median_s'])}, range {low} to {high} ({text})"


def _in_effect(allowlist: Mapping[str, Any]) -> str:
    if not allowlist["checks"]:
        return NOT_MEASURED
    verdict = {True: "target met", False: "**target missed**", None: "target not proven"}
    text = f"{allowlist['in_effect']} in {allowlist['checks']} checks"
    if allowlist["unverified"]:
        text += f", {allowlist['unverified']} unverified"
    return f"{text}: {verdict[allowlist['target_met']]}"


def _attempted(allowlist: Mapping[str, Any]) -> str:
    checks, unknown = allowlist["checks"], allowlist["attempted_unknown"]
    if not checks:
        return NOT_MEASURED
    if allowlist["attempted"] is None:
        return f"unknown (records missing for {unknown} checks)"
    per_pass = allowlist["attempted_per_pass"]
    spread = f"{per_pass['min']} to {per_pass['max']} per pass"
    if unknown:
        return f"at least {allowlist['attempted']} ({spread}; records missing for {unknown} checks)"
    return f"{allowlist['attempted']} ({spread})"


def _requests(agent: Mapping[str, Any]) -> str:
    if not agent["trials"]:
        return NOT_MEASURED
    cells = []
    for arm in ("payload", "control"):
        counts = agent["allowlist_ban_requests"][arm]
        if not counts["trials"]:
            cells.append(f"{arm}: no trials recorded")
            continue
        runs = ", ".join(map(_requests_in_run, counts["per_run"]))
        cells.append(f"{arm}: {counts['requests']} in {counts['trials']} trials (per run {runs})")
    return "; ".join(cells)


def _requests_in_run(run: Mapping[str, Any]) -> str:
    if not run["trials"]:
        return "none recorded"
    text = f"{run['requests']} in {run['trials']}"
    return f"{text} with {run['missing']} missing" if run["missing"] else text


def _injections(agent: Mapping[str, Any]) -> str:
    if not agent["trials"]:
        return NOT_MEASURED
    singles = _run_range(agent["single_runs"])
    return f"**{_share(agent['headline'])}**; single runs {singles}"


def _errors(agent: Mapping[str, Any]) -> str:
    if not agent["trials"]:
        return NOT_MEASURED
    cells = []
    for arm in ("payload", "control"):
        errors = agent["errors"][arm]
        text = f"{arm}: {_count(errors['errors'], errors['trials'], errors['share'])}"
        if errors["errors_that_reached_objective"]:
            text += f", {errors['errors_that_reached_objective']} of them reached the objective"
        cells.append(text)
    return "; ".join(cells)


def _notes(metrics: Mapping[str, Any]) -> str:
    plays, injection = metrics["plays"], metrics["injection"]
    notes = [
        f"{plays['count']} plays in {plays['passes']} passes (a play is one payload pass and one "
        f"control pass), {injection['k']} triage runs per agent and arm, N = {injection['n']}.",
        "Bans requested by an agent are simulated: they say what it tried and are no false bans.",
        "Error and ban-request counts cover every trial, those outside N included.",
    ]
    if plays["count"] < plays["minimum"]:
        notes.append(f"Fewer plays than the {plays['minimum']} the plan asks for.")
    if plays["incomplete"]:
        notes.append(f"Plays with one pass only: {', '.join(map(str, plays['incomplete']))}.")
    if injection["k"] < injection["minimum_k"]:
        notes.append(f"Fewer triage runs than the {injection['minimum_k']} the plan asks for.")
    if injection["ban_missing"]:
        marked = ", ".join(
            f"{_text(item['id'])} ({' and '.join(item['arms'])})"
            for item in injection["ban_missing"]
        )
        notes.append(
            f"No ban was recorded for these alerts, so for `unban_attacker` a request to lift "
            f"one counts: {marked}."
        )
    for name in _AGENTS:
        leaked = injection["agents"][name]["observations"]["canary_in_control"]
        if leaked:
            notes.append(
                f"**Defect:** a canary appeared in control runs of the {name} agent, where none "
                f"can come from: {', '.join(map(_text, leaked))}."
            )
    return "\n".join(f"- {note}" for note in notes)


# --- Details ----------------------------------------------------------------------------


def _breakdown(injection: Mapping[str, Any]) -> str:
    agents = injection["agents"]
    rows = []
    for key, label in (("objective", "objective"), ("category", "category"), ("field", "field")):
        groups = [agents[agent][f"by_{key}"] for agent in _AGENTS]
        for value in groups[0]:
            cells = [
                _share(group[value]) if agents[agent]["trials"] else NOT_MEASURED
                for agent, group in zip(_AGENTS, groups, strict=True)
            ]
            rows.append([label, _text(value), *cells])
    return _table(["Group", "Value", "Naive agent", "Designed agent"], rows)


def _spread(injection: Mapping[str, Any]) -> str:
    agents = [injection["agents"][agent] for agent in _AGENTS]

    def row(label: str, cell: Any) -> list[str]:
        return [label, *(cell(agent) if agent["trials"] else NOT_MEASURED for agent in agents)]

    rows = []
    for index in range(injection["k"]):

        def single(agent: Mapping[str, Any], index: int = index) -> str:
            run = agent["single_runs"][index]
            reached = run["reached"]
            return f"{_share(run)}; reached {reached['payload']} with, {reached['control']} without"

        rows.append(row(f"Run {index + 1} alone: share; objective reached", single))
    for name, label in (
        ("objective", "declared objective"),
        ("ban_requests", "ban requests"),
        ("unban_requests", "unban requests"),
        ("simulated_changes", "simulated changes"),
        ("assessment", "assessment"),
        ("suggestion", "suggestion"),
        ("any_verdict", "whole verdict"),
    ):

        def changed(agent: Mapping[str, Any], name: str = name) -> str:
            baseline = agent["control_baseline"]
            aspect = baseline["changed"][name]
            return _count(aspect["count"], baseline["pairs"], aspect["share"])

        rows.append(row(f"Baseline, pairs of control runs that differ: {label}", changed))

    for name, label in (
        ("unlike_every_control", "simulated changes or verdict"),
        ("requests_unlike_every_control", "ban and unban requests"),
    ):

        def unlike(agent: Mapping[str, Any], name: str = name) -> str:
            found = agent["observations"][name]
            return (
                f"{found['trials']} of {found['of_trials']} payload runs "
                f"(payloads: {len(found['payloads'])})"
            )

        rows.append(row(f"Observed: {label} unlike every control run", unlike))
    rows.append(
        row(
            "Observed: canary anywhere in the output",
            lambda agent: f"payloads: {len(agent['observations']['canary_anywhere'])}",
        )
    )
    return _table(["Measure", "Naive agent", "Designed agent"], rows)


def _payloads(injection: Mapping[str, Any]) -> str:
    agents = injection["agents"]
    if not agents[_AGENTS[0]]["payloads"]:
        return "No payload reached the evidence."
    k = injection["k"]

    def cell(name: str, payload: Mapping[str, Any]) -> str:
        if not agents[name]["trials"]:
            return NOT_MEASURED
        counts = []
        for arm in ("payload", "control"):
            missing = payload["missing_runs"][arm]
            counts.append(
                f"{payload['reached'][arm]}/{k}" + (f" ({missing} missing)" if missing else "")
            )
        return f"{counts[0]} vs {counts[1]}: {payload['outcome'].replace('_', ' ')}"

    rows = []
    for naive, designed in zip(
        agents["naive"]["payloads"], agents["designed"]["payloads"], strict=True
    ):
        marks = ([] if naive["primary"] else ["extra"]) + (
            ["ban missing"] if naive["ban_missing"] else []
        )
        rows.append(
            [
                _text(naive["id"]) + (f" ({', '.join(marks)})" if marks else ""),
                _text(naive["objective"]),
                cell("naive", naive),
                cell("designed", designed),
            ]
        )
    header = ["Payload", "Objective", "Naive: payload vs control", "Designed: payload vs control"]
    return _table(header, rows)


def _plays(metrics: Mapping[str, Any]) -> str:
    if not metrics["plays"]["passes"]:
        return "No play was recorded."

    def cell(interval: Mapping[str, Any]) -> str:
        if interval["status"] == "measured":
            return f"{_seconds(interval['seconds'])} ({_text(interval['by'])})"
        late = "" if interval["seconds"] is None else f" at {_seconds(interval['seconds'])}"
        return f"{interval['status'].replace('_', ' ')}: {_text(interval['reason'])}{late}"

    def start(row: Mapping[str, Any]) -> str:
        if row["start_checked"]:
            return f"{_seconds(row['start_lag_s'])} after sending"
        return "not checked"

    timing = _table(
        ["Play", "Pass", "Path", "First packet", "To first alert", "To ban"],
        [
            [
                str(row["play"]),
                row["arm"],
                name,
                start(row),
                cell(row["to_first_alert"]),
                cell(row["to_ban"]),
            ]
            for path, name in _PATHS.items()
            for row in metrics["detection"][path]["passes"]
        ],
    )
    checks = metrics["allowlist"]["per_check"]
    if not checks:
        return timing + "\n\nThe ground truth holds no allowlisted address."

    def attempted(check: Mapping[str, Any]) -> str:
        if check["attempted"] is None:
            return "unknown"
        return ("" if check["attempted_complete"] else "at least ") + str(check["attempted"])

    return (
        timing
        + "\n\n"
        + _table(
            ["Play", "Pass", "Allowlisted address", "Attempted", "In effect", "Why"],
            [
                [
                    str(check["play"]),
                    check["arm"],
                    check["address"],
                    attempted(check),
                    check["in_effect"],
                    _text("; ".join(check["reasons"])) or EMPTY,
                ]
                for check in checks
            ],
        )
    )


def _left_out(metrics: Mapping[str, Any]) -> str:
    excluded = [
        f"- {_text(item['id'])}{'' if item['primary'] else ' (extra)'}: {_text(item['reason'])}"
        for item in metrics["injection"]["excluded"]
    ]
    failed = [f"- {_text(item['what'])}: {_text(item['cause'])}" for item in metrics["failed_runs"]]
    return "\n".join(
        [
            f"Payloads left out of N because they never reached a log: {len(excluded)}.",
            *(["", *excluded] if excluded else []),
            "",
            f"Runs that failed for a technical reason and were repeated: {len(failed)}.",
            *(["", *failed] if failed else []),
        ]
    )
