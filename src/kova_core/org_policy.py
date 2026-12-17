"""Opt-in, local organization controls. Rules are data, never executable expressions."""

from datetime import UTC, date, datetime
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from kova_core.controls import matches
from kova_core.models.finding import PolicyAction, PolicyEnrichment, ScanCategory


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Rule(Strict):
    id: str = Field(pattern=r"^ORG-[A-Z0-9-]{1,48}$")
    target: str = Field(pattern=r"^(agent|mcp|skill|kubernetes|terraform:[a-z0-9_]+)$")
    field: str = Field(pattern=r"^[a-zA-Z0-9_.-]+$", max_length=160)
    equals: bool | str | int
    severity: Literal["low", "medium", "high", "critical"]
    title: str = Field(min_length=1, max_length=120)
    remediation: str = Field(min_length=1, max_length=500)
    control: str = Field(default="CM-6", pattern=r"^[A-Z]{2}-[0-9]+$")


class ExceptionEntry(Strict):
    finding_id: str = Field(pattern="^[a-f0-9]{16}$")
    ticket: str = Field(pattern=r"^[A-Za-z0-9_.-]{1,64}$")
    owner: str = Field(min_length=1, max_length=120)
    reason: str = Field(min_length=1, max_length=400)
    expires: date


class Policy(Strict):
    rules: list[Rule] = Field(default_factory=list, max_length=500)
    exceptions: list[ExceptionEntry] = Field(default_factory=list, max_length=2000)

    @model_validator(mode="after")
    def unique(self):
        for ids in ([r.id for r in self.rules], [e.finding_id for e in self.exceptions]):
            if len(ids) != len(set(ids)):
                raise ValueError("Duplicate policy key")
        return self

    def checks(self, target, body):
        for r in self.rules:
            if target == r.target and matches(body, r.field, r.equals):
                yield r.id

    def apply(self, findings, warnings):
        today = datetime.now(UTC).date()
        by_id = {e.finding_id: e for e in self.exceptions}
        for f in findings:
            e = by_id.get(f.id)
            if not e:
                continue
            if e.expires <= today or f.category == ScanCategory.SECRETS:
                warnings.append(f"Inactive exception {e.ticket} for {f.id}")
                continue
            f.policy = PolicyEnrichment(
                action=PolicyAction.IGNORE,
                exception_id=e.ticket,
                rule_matched="organization_exception",
            )
            f.metadata["exception"] = e.model_dump(mode="json")


def load(path: Path):
    if not path.is_file() or path.stat().st_size > 1_000_000:
        raise ValueError("Invalid policy file")
    doc = Policy.model_validate(yaml.safe_load(path.read_text()))
    if not doc.rules and not doc.exceptions:
        raise ValueError("Empty policy")
    return doc
