"""On while a problem of level WARNING or ERROR is open."""

from __future__ import annotations

from typing import Any

from homeassistant.components.binary_sensor import (
    ENTITY_ID_FORMAT,
    BinarySensorDeviceClass,
    BinarySensorEntity,
    BinarySensorEntityDescription,
)
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback

from .coordinator import DmarcMonitorConfigEntry
from .entity import DmarcMonitorEntity, apply_default_entity_ids
from .messages import fit, plain_reporters, problem_title

# The recorder drops attributes beyond 16 KiB, and a forged report can open any
# number of problems.
MAX_LISTED_PROBLEMS = 20
MAX_LISTED_REPORTERS = 3
# In bytes, not characters.
MAX_TITLE_BYTES = 240
MAX_REPORTER_BYTES = 100

MAIL_PROBLEM = BinarySensorEntityDescription(
    key="mail_problem",
    translation_key="mail_problem",
    device_class=BinarySensorDeviceClass.PROBLEM,
)


async def async_setup_entry(
    hass: HomeAssistant,
    entry: DmarcMonitorConfigEntry,
    async_add_entities: AddConfigEntryEntitiesCallback,
) -> None:
    entities = [MailProblemSensor(entry.runtime_data, entry, MAIL_PROBLEM)]
    apply_default_entity_ids(entities, ENTITY_ID_FORMAT)
    async_add_entities(entities)


class MailProblemSensor(DmarcMonitorEntity, BinarySensorEntity):
    @property
    def is_on(self) -> bool:
        return self.coordinator.data.has_problem

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        domain = self.coordinator.rules.domain
        language = self.hass.config.language
        open_problems = self.coordinator.data.open_problems
        return {
            "problems": [
                {
                    "rule": p.rule,
                    "level": p.level,
                    "title": fit(
                        problem_title(p.as_dict(), domain, language), MAX_TITLE_BYTES
                    ),
                    "since": p.opened_at.isoformat(),
                    "last_seen": p.last_seen.isoformat(),
                    "count": p.count,
                    "reporters": [
                        fit(name, MAX_REPORTER_BYTES)
                        for name in plain_reporters(p.as_dict(), MAX_LISTED_REPORTERS)
                    ],
                }
                for p in open_problems[:MAX_LISTED_PROBLEMS]
            ],
            "problem_count": len(open_problems),
        }
