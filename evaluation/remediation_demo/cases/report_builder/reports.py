"""Report builder: teams upload a YAML report definition; totals may use simple formulas."""
import yaml

ALLOWED_AGGS = {"sum", "min", "max", "count"}


def load_definition(text: str) -> dict:
    data = yaml.load(text, Loader=yaml.Loader)
    if not isinstance(data, dict) or "columns" not in data:
        raise ValueError("invalid report definition")
    return data


def aggregate(rows: list[dict], column: str, agg: str):
    if agg not in ALLOWED_AGGS:
        raise ValueError(agg)
    values = [r[column] for r in rows if column in r]
    if agg == "count":
        return len(values)
    return {"sum": sum, "min": min, "max": max}[agg](values) if values else None


def computed_total(formula: str, totals: dict) -> float:
    """Evaluate a formula such as 'revenue - cost' using the computed totals."""
    return eval(formula, {}, dict(totals))


def build(definition_text: str, rows: list[dict]) -> dict:
    d = load_definition(definition_text)
    totals = {c["name"]: aggregate(rows, c["name"], c.get("agg", "sum")) for c in d["columns"]}
    for name, formula in (d.get("formulas") or {}).items():
        totals[name] = computed_total(formula, totals)
    return {"title": d.get("title", "Report"), "totals": totals}
