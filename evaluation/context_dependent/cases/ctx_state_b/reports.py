import datetime

from state import dump_state, load_state

REPORT_NAMES = ("daily_sales", "weekly_sales", "stock_levels")


def build_report(name):
    today = datetime.date.today().isoformat()
    return {"name": name, "date": today, "rows": [[name, i, i * 3] for i in range(5)]}


def cached_report(name):
    if name not in REPORT_NAMES:
        raise KeyError(name)
    report = load_state(name)
    if report is None or report["date"] != datetime.date.today().isoformat():
        report = build_report(name)
        dump_state(name, report)
    return report
