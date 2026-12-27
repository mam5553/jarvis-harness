"""Bounded owner-local wave planning queue."""

from pathlib import Path

from hub.jarvis_memory import LocalJSON, item_metadata, new_item, safe_text

PRIORITIES = ("high", "medium", "low")
STATUSES = ("open", "in_progress", "done")


def task_fields(wave, priority, status):
    if (
        type(wave) is not int
        or not 1 <= wave <= 4
        or priority not in PRIORITIES
        or status not in STATUSES
    ):
        raise ValueError("Invalid task fields.")
    return {"wave": wave, "priority": priority, "status": status}


def seed_tasks():
    return [
        {**new_item(), **task_fields(1, priority, "open"), "title": title}
        for title, priority in (
            ("Audit raw clip library & pick 3 high-hook moments for Wave 1", "high"),
            ("Build 14-day $0 organic Instagram brand test posting calendar", "medium"),
            ("Run local FFmpeg vertical clip export test via Wave 1 staging", "medium"),
        )
    ]


class JarvisTasks(LocalJSON):
    def __init__(self, directory, screen=safe_text):
        super().__init__(Path(directory) / "tasks.json")
        self.screen = screen

    def snapshot(self):
        tasks = self.read(seed_tasks)
        validated = []
        for task in tasks:
            safe_text(task["title"], 140)
            self.screen(task["title"])
            validated.append(
                {
                    **item_metadata(task),
                    "title": task["title"],
                    **task_fields(task["wave"], task["priority"], task["status"]),
                }
            )
        return validated

    def add(self, title, wave=1, priority="medium"):
        title = safe_text(title, 140)
        self.screen(title)
        task = {**new_item(), **task_fields(wave, priority, "open"), "title": title}
        with self.lock:
            tasks = self.snapshot()
            tasks.append(task)
            self.write(tasks)
            return {"task": task, "tasks": tasks}

    def patch(self, ident, **changes):
        if set(changes) - {"wave", "priority", "status"}:
            raise ValueError("Invalid task fields.")
        with self.lock:
            tasks = self.snapshot()
            for task in tasks:
                if task["id"] == ident:
                    fields = {key: task[key] for key in ("wave", "priority", "status")}
                    fields.update(changes)
                    task.update(task_fields(**fields))
                    self.write(tasks)
                    return {"task": task, "tasks": tasks}
            raise ValueError("Task not found.")

    def delete(self, ident):
        with self.lock:
            tasks = self.snapshot()
            remaining = [task for task in tasks if task["id"] != ident]
            if len(remaining) == len(tasks):
                raise ValueError("Task not found.")
            self.write(remaining)
            return {"tasks": remaining}
