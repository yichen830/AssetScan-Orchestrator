from datetime import datetime


def now_str() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def seconds_str(seconds: float) -> str:
    return f"{seconds:.1f}s"

