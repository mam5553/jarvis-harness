"""Pure offline scorecard. No backend is selected."""

SELECTED_BACKEND = "unselected"
FLAGS = (
    "captures_screen",
    "injects_input",
    "supports_kill_switch",
    "shell_escape",
    "network_default",
    "windows_supported",
)


def evaluate_backend(report):
    if type(report) is not dict or set(report) != {
        "name",
        "version",
        "license",
        "vram_mib_claim",
        *FLAGS,
    }:
        return "rejected"
    if (
        report["name"] not in ("opensky", "opendive", "cua")
        or any(type(report[key]) is not str for key in ("version", "license"))
        or any(type(report[key]) is not bool for key in FLAGS)
        or type(report["vram_mib_claim"]) is not int
        or report["vram_mib_claim"] < 0
    ):
        return "rejected"
    return (
        "eligible_for_later_trial"
        if report["supports_kill_switch"]
        and report["windows_supported"]
        and not report["shell_escape"]
        and not report["network_default"]
        else "rejected"
    )
