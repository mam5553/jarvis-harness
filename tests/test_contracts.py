from hub.contracts import Tier, Slot
import pytest


def test_contract():
    assert len(Tier) == 3 and len(Slot) == 8
    for cls in (Slot, Tier):
        with pytest.raises(ValueError):
            cls("unknown")
