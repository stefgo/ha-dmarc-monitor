"""Statistics of the last seven days and the state of the API."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import asdict, dataclass
from datetime import datetime
from typing import Any

from homeassistant.components.sensor import (
    ENTITY_ID_FORMAT,
    SensorDeviceClass,
    SensorEntity,
    SensorEntityDescription,
    SensorStateClass,
)
from homeassistant.const import PERCENTAGE, EntityCategory
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback

from .coordinator import (
    API_AUTH_FAILED,
    API_CANNOT_CONNECT,
    API_OK,
    DmarcMonitorConfigEntry,
    MonitorData,
)
from .entity import DmarcMonitorEntity, apply_default_entity_ids
from .messages import plain

# The recorder drops attributes beyond 16 KiB, and forged reports can bring any
# number of names.
MAX_LISTED_REPORTERS = 20


def _by_reporter(data: MonitorData) -> dict[str, dict[str, int]]:
    """The reporters with the most messages, by a name that is safe to show."""
    shown: dict[str, dict[str, int]] = {}
    for name, stats in data.stats.by_reporter.items():
        values = asdict(stats)
        # Two names may look the same once cleaned.
        row = shown.setdefault(plain(name) or "–", dict.fromkeys(values, 0))
        for key, value in values.items():
            row[key] += value
    top = sorted(shown.items(), key=lambda item: item[1]["messages"], reverse=True)
    return dict(top[:MAX_LISTED_REPORTERS])


@dataclass(frozen=True, kw_only=True)
class DmarcSensorDescription(SensorEntityDescription):
    value_fn: Callable[[MonitorData], float | int | datetime | None]
    attrs_fn: Callable[[MonitorData], dict[str, Any]] | None = None


SENSORS: tuple[DmarcSensorDescription, ...] = (
    DmarcSensorDescription(
        key="dmarc_pass_rate",
        translation_key="dmarc_pass_rate",
        native_unit_of_measurement=PERCENTAGE,
        state_class=SensorStateClass.MEASUREMENT,
        suggested_display_precision=1,
        value_fn=lambda d: d.stats.pass_rate,
        attrs_fn=lambda d: {"passed": d.stats.passed, "failed": d.stats.failed},
    ),
    DmarcSensorDescription(
        key="dmarc_messages",
        translation_key="dmarc_messages",
        state_class=SensorStateClass.MEASUREMENT,
        value_fn=lambda d: d.stats.messages,
        attrs_fn=lambda d: {
            "passed": d.stats.passed,
            "failed": d.stats.failed,
            "reports": d.stats.dmarc_reports,
            "by_reporter": _by_reporter(d),
            "reporter_count": len(d.stats.by_reporter),
        },
    ),
    DmarcSensorDescription(
        key="tls_failed_sessions",
        translation_key="tls_failed_sessions",
        state_class=SensorStateClass.MEASUREMENT,
        value_fn=lambda d: d.stats.tls_failed,
        attrs_fn=lambda d: {
            "successful": d.stats.tls_successful,
            "reports": d.stats.tls_reports,
        },
    ),
    DmarcSensorDescription(
        key="last_report",
        translation_key="last_report",
        device_class=SensorDeviceClass.TIMESTAMP,
        value_fn=lambda d: d.stats.last_report_at,
        attrs_fn=lambda d: {
            "reporter": plain(d.stats.last_report_from or "") or None,
            "kind": d.stats.last_report_kind,
        },
    ),
)

API_STATUS = SensorEntityDescription(
    key="api_status",
    translation_key="api_status",
    device_class=SensorDeviceClass.ENUM,
    options=[API_OK, API_AUTH_FAILED, API_CANNOT_CONNECT],
    entity_category=EntityCategory.DIAGNOSTIC,
)


async def async_setup_entry(
    hass: HomeAssistant,
    entry: DmarcMonitorConfigEntry,
    async_add_entities: AddConfigEntryEntitiesCallback,
) -> None:
    coordinator = entry.runtime_data
    entities: list[DmarcMonitorEntity] = [
        DmarcSensor(coordinator, entry, description) for description in SENSORS
    ]
    entities.append(ApiStatusSensor(coordinator, entry, API_STATUS))
    apply_default_entity_ids(entities, ENTITY_ID_FORMAT)
    async_add_entities(entities)


class DmarcSensor(DmarcMonitorEntity, SensorEntity):
    entity_description: DmarcSensorDescription

    @property
    def native_value(self) -> float | int | datetime | None:
        return self.entity_description.value_fn(self.coordinator.data)

    @property
    def extra_state_attributes(self) -> dict[str, Any] | None:
        if self.entity_description.attrs_fn is None:
            return None
        return self.entity_description.attrs_fn(self.coordinator.data)


class ApiStatusSensor(DmarcMonitorEntity, SensorEntity):
    """Stays available when the API fails — that is what it reports."""

    @property
    def available(self) -> bool:
        return True

    @property
    def native_value(self) -> str:
        return self.coordinator.api_status

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        return {"detail": self.coordinator.api_detail}
