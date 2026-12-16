from datetime import datetime, timezone


def fmt_dt(ts, seconds=True):
    if ts is None:
        return "-"
    return datetime.fromtimestamp(float(ts), timezone.utc).astimezone().strftime(
        "%d %b %Y, %H:%M:%S" if seconds else "%d %b %Y, %I:%M %p")


def register_filters(app):
    @app.template_filter("dt")
    def dt(ts):
        return fmt_dt(ts)

    @app.template_filter("hours_left")
    def hours_left(seconds):
        if seconds is None:
            return "-"
        h, m = divmod(max(0, int(seconds)) // 60, 60)
        return f"{h}h {m:02d}m"

    @app.template_filter("dtlocal")
    def dtlocal(ts):
        """Value for <input type=datetime-local> (server's local time)."""
        if ts is None:
            return ""
        return datetime.fromtimestamp(float(ts)).strftime("%Y-%m-%dT%H:%M")

    @app.template_filter("mins")
    def mins(seconds):
        if seconds is None:
            return "-"
        seconds = max(0, int(seconds))
        return f"{seconds // 60}m {seconds % 60:02d}s"

    @app.template_filter("dur")
    def dur(seconds):
        """How long an incident lasted: '8 s', '2 min 05 s', '1 h 03 min'."""
        if seconds is None:
            return "-"
        s = max(0, int(round(seconds)))
        if s < 60:
            return f"{s} s"
        if s < 3600:
            return f"{s // 60} min {s % 60:02d} s"
        return f"{s // 3600} h {(s % 3600) // 60:02d} min"

    @app.template_filter("pct")
    def pct(score, max_score):
        if score is None or not max_score:
            return "-"
        return f"{100.0 * score / max_score:.1f}%"
