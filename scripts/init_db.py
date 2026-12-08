"""Initialize the SQLite database and ingest the YAML knowledge base."""

from symagent import kb
from symagent.db import init_db


def main() -> None:
    conn = init_db()
    stats = kb.ingest_all(conn)
    print("ingested:", stats)
    print("stats:", kb.stats(conn))


if __name__ == "__main__":
    main()
