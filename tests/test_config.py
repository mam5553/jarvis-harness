from hub.config import load
import pytest


def test_example(config_path):
    assert load(config_path)["max_local_heavy_jobs"] == 1


@pytest.mark.parametrize(
    "before,after",
    [
        ("disabled", "cloud"),
        ("= 1", "= 2"),
        ("= 0", "= false"),
        ("explicit_only", "auto"),
        ("[slots]", "unknown=true\n[slots]"),
    ],
)
def test_reject(config_path, tmp_path, before, after):
    p = tmp_path / "invalid.toml"
    p.write_text(config_path.read_text().replace(before, after))
    with pytest.raises(ValueError):
        load(p)
