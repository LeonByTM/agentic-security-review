"""Blinded sample of confirmed findings for the explanation-usefulness rating (protocol decision D6).

Read-only on the evaluation output. Draws `--per-mode` confirmed findings from mode B (llm) and mode C
(combined) of one repeat with a recorded random seed, shuffles them, and writes into `--dest`:

* `rating_sheet.md`  — the items WITHOUT mode, run id or finding id (the rater sees only the case
  file, lines, category and the explanation);
* `ratings.csv`      — template: item, score (0/1/2), comment;
* `rating_key.json`  — item -> mode, run id, case, finding id, seed (open only after rating).

Rubric: 0 = wrong or unhelpful, 1 = partially correct, 2 = correct and actionable.

    python scripts/sample_explanations.py evaluation/results/<run>/eval-benchmark-<ts> --seed 20261214 \
        --dest evaluation/results/<run>/rating
"""

from __future__ import annotations

import argparse
import json
import random
from pathlib import Path

MODES = ("llm", "combined")


def confirmed_findings(out_dir: Path, mode: str, repeat: int) -> list[dict]:
    records = json.loads((out_dir / "records.json").read_text())
    items = []
    for rec in sorted(records.get(mode, []), key=lambda r: (r["case_id"], r["run_id"])):
        if rec.get("repeat") != repeat or rec.get("score") is None:
            continue
        res = out_dir / "runs" / rec["case_id"] / rec["run_id"] / "result.json"
        if not res.is_file():
            continue
        for f in json.loads(res.read_text()).get("findings", []):
            if f.get("status") == "confirmed":
                items.append({"mode": mode, "run_id": rec["run_id"], "case_id": rec["case_id"], "finding": f})
    return items


def draw(out_dir: Path, seed: int, per_mode: int, repeat: int) -> list[dict]:
    rng = random.Random(seed)
    sample = []
    for mode in MODES:
        pool = confirmed_findings(out_dir, mode, repeat)
        sample += rng.sample(pool, min(per_mode, len(pool)))
    rng.shuffle(sample)
    return sample


def _sheet_item(n: int, item: dict) -> list[str]:
    f = item["finding"]
    lines = [f"## Item {n}", "",
             f"- Case: `{item['case_id']}` — `{f['path']}` lines {f['start_line']}–{f['end_line']}",
             f"- Category: {f['category']} ({f.get('cwe') or 'n/a'}), severity {f.get('severity')}",
             f"- Title: {f.get('title', '')}", "", "**Explanation:**", "",
             (f.get("rationale") or f.get("description") or "").strip(), ""]
    if f.get("recommendation"):
        lines += ["**Recommendation:**", "", f["recommendation"].strip(), ""]
    for ev in f.get("evidence", []):
        lines += [f"Evidence `{ev['path']}:{ev['start_line']}-{ev['end_line']}` ({ev.get('status')}):", "```python",
                  ev.get("quote", ""), "```", ""]
    lines += ["Score (0/1/2): ____   Comment: ____", ""]
    return lines


def write(sample: list[dict], dest: Path, seed: int, out_dir: Path, repeat: int) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    sheet = ["# Explanation usefulness rating (blinded)", "",
             f"Source: `{out_dir}` repeat {repeat}, seed {seed}. Mode is hidden. Rubric: 0 = wrong or unhelpful, "
             "1 = partially correct, 2 = correct and actionable. Open the case file to judge; record scores in "
             "`ratings.csv`; open `rating_key.json` only after rating.", ""]
    for n, item in enumerate(sample, 1):
        sheet += _sheet_item(n, item)
    (dest / "rating_sheet.md").write_text("\n".join(sheet))
    (dest / "ratings.csv").write_text("item,score,comment\n" + "".join(f"{n},,\n" for n in range(1, len(sample) + 1)))
    key = {"source": str(out_dir), "repeat": repeat, "seed": seed,
           "items": {str(n): {"mode": it["mode"], "run_id": it["run_id"], "case_id": it["case_id"],
                              "finding_id": it["finding"]["id"]} for n, it in enumerate(sample, 1)}}
    (dest / "rating_key.json").write_text(json.dumps(key, indent=2) + "\n")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("out_dir", type=Path)
    ap.add_argument("--seed", type=int, required=True)
    ap.add_argument("--per-mode", type=int, default=10)
    ap.add_argument("--repeat", type=int, default=0)
    ap.add_argument("--dest", type=Path, required=True)
    args = ap.parse_args(argv)
    sample = draw(args.out_dir, args.seed, args.per_mode, args.repeat)
    write(sample, args.dest, args.seed, args.out_dir, args.repeat)
    counts = {m: sum(1 for s in sample if s["mode"] == m) for m in MODES}
    print(f"wrote {len(sample)} items to {args.dest} ({counts})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
