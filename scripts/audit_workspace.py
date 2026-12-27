from isolated_test_copy import ROOT, PATCHES

if __name__ == "__main__":
    dev = ROOT / "dev"
    for name in PATCHES:
        if not (dev / name).is_file():
            raise FileNotFoundError(name)
    print(
        "runtime packages",
        sum(p.is_dir() for p in dev.glob("jarvis_*")),
        "legacy test modules",
        len(list((dev / "tests").glob("test_*.py"))),
    )
