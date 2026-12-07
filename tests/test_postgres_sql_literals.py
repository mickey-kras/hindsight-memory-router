from __future__ import annotations

import ast
from pathlib import Path

import pytest
from psycopg._queries import PostgresQuery
from psycopg.adapt import Transformer

from memory_router import db as db_module

_CALLS = {"execute", "fetchone", "fetchall"}


def _literal_statements() -> list[tuple[str, str]]:
    found = [(f"SCHEMA[{index}]", sql) for index, sql in enumerate(db_module.SCHEMA)]
    for path in sorted(Path(db_module.__file__).parent.glob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr in _CALLS
                and node.args
                and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)
            ):
                found.append((f"{path.name}:{node.lineno}", node.args[0].value))
    return found


@pytest.mark.parametrize(("where", "statement"), _literal_statements())
def test_the_postgres_driver_accepts_every_literal_statement(where: str, statement: str) -> None:
    # The Postgres transaction always passes a parameter tuple, so psycopg parses % in the
    # statement as a placeholder: a literal LIKE pattern must be a parameter instead.
    sql = db_module.PostgresTx.sql(statement)
    params = tuple(1 for _ in range(sql.count("%s")))
    PostgresQuery(Transformer()).convert(sql, params)
