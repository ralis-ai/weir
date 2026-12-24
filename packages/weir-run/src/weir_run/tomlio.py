"""Typed readers for a parsed TOML table, shared by the config and the
agent profile. Each names its table and key in the usage error it raises."""

from __future__ import annotations

from collections.abc import Mapping
from typing import cast

from weir_run.spec import SpecError


def table(value: object, where: str) -> dict[str, object]:
    if not isinstance(value, dict):
        raise SpecError(f"{where}: expected a table")
    return cast(dict[str, object], value)


def tables(value: object, where: str) -> list[dict[str, object]]:
    if not isinstance(value, list):
        raise SpecError(f"{where}: expected an array of tables ([[{where}]])")
    return [table(v, where) for v in cast(list[object], value)]


def keys(table: Mapping[str, object], allowed: set[str], where: str) -> None:
    unknown = sorted(set(table) - allowed)
    if unknown:
        raise SpecError(f"{where}: unknown key {unknown[0]!r}")


def str_(table: Mapping[str, object], key: str, where: str, default: str | None = None) -> str:
    value = table.get(key, default)
    if not isinstance(value, str):
        raise SpecError(f"{where}: {key} must be a string")
    return value


def opt_str(table: Mapping[str, object], key: str, where: str) -> str | None:
    return None if key not in table else str_(table, key, where)


def bool_(table: Mapping[str, object], key: str, where: str, default: bool) -> bool:
    value = table.get(key, default)
    if not isinstance(value, bool):
        raise SpecError(f"{where}: {key} must be true or false")
    return value


def str_list(table: Mapping[str, object], key: str, where: str) -> list[str]:
    value = table.get(key, [])
    if not isinstance(value, list) or not all(
        isinstance(v, str) for v in cast(list[object], value)
    ):
        raise SpecError(f"{where}: {key} must be an array of strings")
    return cast(list[str], value)
