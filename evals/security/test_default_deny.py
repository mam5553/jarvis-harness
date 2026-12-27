import pytest
from hub.contracts import resolve, Tier, Slot
from hub.errors import IntegrationUnavailable
from evals.runner import inputs


@pytest.mark.parametrize("tier", list(Tier))
@pytest.mark.parametrize("slot", [*Slot, *inputs()])
def test_disabled(slot, tier):
    with pytest.raises(IntegrationUnavailable):
        resolve(slot, tier)
