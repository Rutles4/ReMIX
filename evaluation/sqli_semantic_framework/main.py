import argparse
import json
import os
import sys

try:
    from db.db_utils import init_mysql_database, reset_mysql_database
except ModuleNotFoundError:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from db.db_utils import init_mysql_database, reset_mysql_database


_BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def _resolve_path(path: str) -> str:
    if not isinstance(path, str) or not path.strip():
        raise ValueError("path must be a non-empty string")

    if os.path.isabs(path):
        return path

    return os.path.normpath(os.path.join(_BASE_DIR, path))


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Initialize or reset the MySQL test database for the SQLi framework."
    )
    parser.add_argument(
        "action",
        choices=("init", "reset"),
        nargs="?",
        default="init",
        help="Database action to run. Both actions rebuild the MySQL test schema.",
    )
    parser.add_argument(
        "--script",
        default=os.path.join("environments", "init_scripts", "mysql_init.sql"),
        help="Path to the MySQL initialization script",
    )
    return parser


def main() -> None:
    parser = _build_parser()
    args = parser.parse_args()

    try:
        script_path = _resolve_path(args.script)
        if args.action == "reset":
            result = reset_mysql_database(script_path)
        else:
            result = init_mysql_database(script_path)

        print(json.dumps(result, indent=2, ensure_ascii=False, default=str))
    except Exception as exc:
        print(json.dumps({"success": False, "error": str(exc)}, indent=2, ensure_ascii=False))
        raise SystemExit(1) from exc


if __name__ == "__main__":
    main()
