"""Run a matchmaking realm server: python -m matchmaking [config.yaml] [--host H] [--port P]"""
import argparse
import logging

from .api.app import create_app
from .config import ServerConfig

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")


def main() -> None:
    parser = argparse.ArgumentParser(prog="matchmaking", description=__doc__)
    parser.add_argument("config", nargs="?", help="YAML config file (default: env-based config)")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args()

    config = ServerConfig.from_yaml(args.config) if args.config else ServerConfig.from_env()
    if config.realm_key_seed is None:
        # Dev convenience only; from_env/from_yaml already warn via _build_context.
        print(f"warning: no realm key configured; ephemeral seed generated for this run")
    app = create_app(config)

    import uvicorn

    uvicorn.run(app, host=args.host, port=args.port, log_level="info")


if __name__ == "__main__":
    main()
