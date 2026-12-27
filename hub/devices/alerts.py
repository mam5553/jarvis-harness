"""Local metadata-only home alerts."""


def home_alert_labels(registry, now):
    labels = []
    for row in registry.records(now):
        if row["status"] != "active":
            labels.append(f"{row['status']}:{row['id']}")
        elif row["permission"] == "approval_required":
            labels.append(f"approval_required:{row['id']}")
    return labels
