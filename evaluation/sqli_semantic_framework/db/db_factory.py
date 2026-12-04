import importlib
import os
from functools import lru_cache
from typing import Any, Dict

try:
    import yaml
except ImportError as exc:
    raise ImportError(
        "PyYAML is required to load config/db_config.yaml. Install it with: pip install PyYAML"
    ) from exc


ConfigDict = Dict[str, Dict[str, Any]]


_BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_CONFIG_FILE = os.path.join(_BASE_DIR, "config", "db_config.yaml")

_DIALECT_ALIASES = {
    "mysql": "mysql",
    "mariadb": "mysql",
}


def _normalize_dialect(dialect: str) -> str:
    if not isinstance(dialect, str):
        raise TypeError("dialect must be a string")

    normalized = dialect.strip().lower()
    if not normalized:
        raise ValueError("dialect must be a non-empty string")

    canonical = _DIALECT_ALIASES.get(normalized)
    if canonical is None:
        supported = ", ".join(sorted(set(_DIALECT_ALIASES.values())))
        raise ValueError(f"Unsupported dialect '{dialect}'. Supported dialects: {supported}")

    return canonical


@lru_cache(maxsize=1)
def _load_yaml_config() -> ConfigDict:
    if not os.path.isfile(_CONFIG_FILE):
        raise FileNotFoundError(f"Database config file not found: {_CONFIG_FILE}")

    try:
        with open(_CONFIG_FILE, "r", encoding="utf-8") as config_file:
            data = yaml.safe_load(config_file) or {}
    except OSError as exc:
        raise OSError(f"Failed to read database config file: {_CONFIG_FILE}") from exc
    except yaml.YAMLError as exc:
        raise ValueError(f"Invalid YAML content in config file: {_CONFIG_FILE}") from exc

    if not isinstance(data, dict):
        raise TypeError("db_config.yaml must contain a top-level mapping")

    connections = data.get("connections", data)
    if not isinstance(connections, dict):
        raise TypeError("Database configuration must be a mapping of dialect names to settings")

    normalized_connections: ConfigDict = {}
    for dialect_name, connection_config in connections.items():
        if not isinstance(dialect_name, str) or not dialect_name.strip():
            raise ValueError("Each database dialect key in db_config.yaml must be a non-empty string")
        if not isinstance(connection_config, dict):
            raise TypeError(f"Configuration for dialect '{dialect_name}' must be a mapping")

        normalized_connections[_normalize_dialect(dialect_name)] = dict(connection_config)

    return normalized_connections


def _require_fields(config: Dict[str, Any], dialect: str, required_fields: Dict[str, type]) -> None:
    for field_name, expected_type in required_fields.items():
        if field_name not in config:
            raise KeyError(f"Missing required field '{field_name}' for dialect '{dialect}'")
        if not isinstance(config[field_name], expected_type):
            raise TypeError(
                f"Field '{field_name}' for dialect '{dialect}' must be of type "
                f"{expected_type.__name__}"
            )
        if expected_type is str and not config[field_name].strip():
            raise ValueError(f"Field '{field_name}' for dialect '{dialect}' must be non-empty")


def _import_driver(module_name: str, package_name: str) -> Any:
    try:
        return importlib.import_module(module_name)
    except ImportError as exc:
        raise ImportError(
            f"{package_name} is required for this dialect. Install it with: pip install {package_name}"
        ) from exc


def _create_mysql_connection(config: Dict[str, Any], use_database: bool = True) -> Any:
    _require_fields(
        config,
        "mysql",
        {
            "host": str,
            "port": int,
            "user": str,
            "password": str,
            "database": str,
        },
    )
    pymysql = _import_driver("pymysql", "pymysql")
    connection_kwargs = {
        "host": config["host"],
        "port": config["port"],
        "user": config["user"],
        "password": config["password"],
        "charset": config.get("charset", "utf8mb4"),
        "autocommit": config.get("autocommit", True),
        "connect_timeout": config.get("connect_timeout", 10),
        "read_timeout": config.get("read_timeout", config.get("connect_timeout", 10)),
        "write_timeout": config.get("write_timeout", config.get("connect_timeout", 10)),
    }
    if use_database:
        connection_kwargs["database"] = config["database"]

    return pymysql.connect(
        **connection_kwargs,
    )


def get_mysql_connection() -> Any:
    all_configs = _load_yaml_config()
    if "mysql" not in all_configs:
        raise KeyError(f"No configuration found for dialect 'mysql' in {_CONFIG_FILE}")
    return _create_mysql_connection(all_configs["mysql"])


def get_mysql_server_connection() -> Any:
    all_configs = _load_yaml_config()
    if "mysql" not in all_configs:
        raise KeyError(f"No configuration found for dialect 'mysql' in {_CONFIG_FILE}")
    return _create_mysql_connection(all_configs["mysql"], use_database=False)


def get_connection(dialect: str) -> Any:
    """
    Create a MySQL connection from config/db_config.yaml.
    """
    normalized_dialect = _normalize_dialect(dialect)
    if normalized_dialect != "mysql":
        raise ValueError("This framework only supports the MySQL test database")
    return get_mysql_connection()


def example_usage() -> None:
    """
    Example usage:

    from db.db_factory import get_connection

    conn = get_connection("mysql")
    print(type(conn).__name__)
    conn.close()
    """
    try:
        conn = get_connection("mysql")
        print(f"MySQL connection created successfully: {type(conn).__name__}")
        conn.close()
    except Exception as exc:
        print(f"Connection failed: {exc}")


if __name__ == "__main__":
    example_usage()
