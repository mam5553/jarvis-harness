"""Owner-only adapter for the existing Briefing constructor."""


class Tier1BriefingSource:
    def __init__(self, vault):
        self.vault = vault

    def read_briefing(self, authority):
        result = {"reminders": [], "medication_alerts": []}
        for record in self.vault.list_labels(authority, briefing=True):
            body = self.vault.read(authority, record["id"])["body"]
            key = (
                "reminders" if record["briefing"] == "reminder" else "medication_alerts"
            )
            result[key].append(body)
        return result
