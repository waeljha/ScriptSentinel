"""TaskIQ periodic scheduler wiring LabelScheduleSource for 15m / 1h / 6h monitoring tiers.

Run with:
`taskiq scheduler app.worker.scheduler:scheduler app.worker.tasks`
"""

from __future__ import annotations

from taskiq import TaskiqScheduler
from taskiq.schedule_sources import LabelScheduleSource

import app.worker.tasks as _registered_tasks  # noqa: F401 — registers scheduled tasks on broker
from app.worker.broker import broker

scheduler = TaskiqScheduler(
    broker=broker,
    sources=[LabelScheduleSource(broker)],
)
