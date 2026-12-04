"""Regenerate database/schema.sql from the models:  python scripts/export_schema.py"""
import sys
from pathlib import Path

from sqlalchemy.dialects import sqlite
from sqlalchemy.schema import CreateIndex, CreateTable

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from app import models  # noqa: E402,F401
from app.extensions import db  # noqa: E402


def main():
    dialect = sqlite.dialect()
    lines = ["-- Generated from app/models.py (SQLite). The app creates these tables itself."]
    for table in db.metadata.sorted_tables:
        lines.append(str(CreateTable(table).compile(dialect=dialect)).strip() + ";")
        for index in sorted(table.indexes, key=lambda i: i.name):
            lines.append(str(CreateIndex(index).compile(dialect=dialect)).strip() + ";")
    target = ROOT / "database" / "schema.sql"
    target.parent.mkdir(exist_ok=True)
    target.write_text("\n\n".join(lines) + "\n", encoding="utf-8")
    print("Wrote", target)


if __name__ == "__main__":
    main()
