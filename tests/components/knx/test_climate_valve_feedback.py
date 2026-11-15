"""Test independent valve feedback through Home Assistant."""

import probatio
import pytest

from homeassistant.components.climate import HVACAction, HVACMode
from homeassistant.components.knx.schema import ClimateSchema
from homeassistant.components.knx.storage.entity_store_schema import CLIMATE_KNX_SCHEMA
from homeassistant.const import Platform
from homeassistant.core import HomeAssistant

from . import KnxEntityGenerator
from .conftest import KNXTestKit


@pytest.mark.parametrize("source", ["binary", "percentage", "mixed"])
@pytest.mark.parametrize("from_ui", [False, True])
async def test_independent_valve_action(
    hass: HomeAssistant,
    knx: KNXTestKit,
    create_ui_entity: KnxEntityGenerator,
    source: str,
    from_ui: bool,
) -> None:
    """Follow actual valves even when selected mode or power disagrees."""
    heating_key = "active" if source in ("binary", "mixed") else "valve"
    cooling_key = "active" if source == "binary" else "valve"
    yaml_suffix = {
        "active": "active_state_address",
        "valve": "command_value_state_address",
    }
    if from_ui:
        await knx.setup_integration()
        await create_ui_entity(
            platform=Platform.CLIMATE,
            entity_data={"name": "test"},
            knx_data={
                "ga_temperature_current": {"state": "1/1/1"},
                "target_temperature": {
                    "ga_temperature_target": {"write": "1/1/2", "state": "1/1/2"}
                },
                f"ga_heating_{heating_key}": {"state": "2/1/1"},
                f"ga_cooling_{cooling_key}": {"state": "2/1/2"},
                "ga_on_off": {"state": "2/1/3"},
            },
        )
    else:
        await knx.setup_integration(
            {
                "climate": {
                    "name": "test",
                    "temperature_address": "1/1/1",
                    "target_temperature_state_address": "1/1/2",
                    f"heating_{yaml_suffix[heating_key]}": "2/1/1",
                    f"cooling_{yaml_suffix[cooling_key]}": "2/1/2",
                    "on_off_state_address": "2/1/3",
                }
            }
        )
    await knx.assert_read("1/1/1", response=(0x07, 0xD0), ignore_order=True)
    await knx.assert_read("1/1/2", response=(0x07, 0xD0), ignore_order=True)
    assert hass.states.get("climate.test").attributes.get("hvac_action") is None
    await knx.assert_read(
        "2/1/1", response=0 if heating_key == "active" else (0,), ignore_order=True
    )
    assert hass.states.get("climate.test").attributes.get("hvac_action") is None
    await knx.assert_read(
        "2/1/2", response=0 if cooling_key == "active" else (0,), ignore_order=True
    )
    await knx.assert_read("2/1/3", response=0, ignore_order=True)
    heating_off = 0 if heating_key == "active" else (0,)
    heating_on = 1 if heating_key == "active" else (1,)
    cooling_off = 0 if cooling_key == "active" else (0,)
    cooling_on = 1 if cooling_key == "active" else (1,)
    await knx.receive_response("2/1/1", heating_on)
    await knx.receive_response("2/1/2", cooling_off)
    knx.assert_state("climate.test", HVACMode.OFF, hvac_action=HVACAction.HEATING)
    await knx.receive_response("2/1/2", cooling_on)
    assert hass.states.get("climate.test").attributes.get("hvac_action") is None
    await knx.receive_response("2/1/1", heating_off)
    knx.assert_state("climate.test", HVACMode.OFF, hvac_action=HVACAction.COOLING)
    await knx.receive_response("2/1/2", cooling_off)
    knx.assert_state("climate.test", HVACMode.OFF, hvac_action=HVACAction.OFF)
    await knx.receive_response("2/1/3", 1)
    knx.assert_state("climate.test", HVACMode.HEAT, hvac_action=HVACAction.IDLE)


@pytest.mark.parametrize("threshold", [-1, 100, float("nan"), float("inf"), True])
def test_invalid_threshold(threshold: float) -> None:
    """Reject invalid thresholds before constructing a device."""
    with pytest.raises(probatio.Invalid):
        ClimateSchema.ENTITY_SCHEMA(
            {
                "name": "test",
                "temperature_address": "1/1/1",
                "target_temperature_state_address": "1/1/2",
                "heating_activity_threshold": threshold,
            }
        )


@pytest.mark.parametrize("side", ["heating", "cooling"])
def test_requires_both_channels(side: str) -> None:
    """Reject incomplete independent feedback in YAML and UI."""
    with pytest.raises(probatio.Invalid, match="both heating and cooling"):
        ClimateSchema.ENTITY_SCHEMA(
            {
                "name": "test",
                "temperature_address": "1/1/1",
                "target_temperature_state_address": "1/1/2",
                f"{side}_active_state_address": "2/1/1",
            }
        )
    with pytest.raises(probatio.Invalid, match="both heating and cooling"):
        CLIMATE_KNX_SCHEMA(
            {
                "ga_temperature_current": {"state": "1/1/1"},
                "target_temperature": {
                    "ga_temperature_target": {"write": "1/1/2", "state": "1/1/2"}
                },
                f"ga_{side}_active": {"state": "2/1/1"},
            }
        )
