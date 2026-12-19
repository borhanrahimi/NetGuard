"""The web dashboard: 'serve'."""

import argparse
import os
import sys

from netguard.cli.common import add_db_option, db_path, positive_int

LOCAL_HOSTS = ("127.0.0.1", "localhost", "::1")


def register(subparsers: argparse._SubParsersAction) -> None:
    serve = subparsers.add_parser("serve", help="start the web dashboard and REST API")
    serve.add_argument(
        "--host",
        default="127.0.0.1",
        help="address to listen on (default: %(default)s, only this computer)",
    )
    serve.add_argument(
        "--port", type=positive_int, default=8000, help="port to listen on (default: %(default)s)"
    )
    add_db_option(serve)
    serve.set_defaults(func=cmd_serve)


def cmd_serve(args: argparse.Namespace) -> int:
    try:
        # Imported here: FastAPI and uvicorn are optional ("web" extras).
        import uvicorn

        from netguard.api import create_app
    except ImportError:
        print(
            "Error: the dashboard needs the web extras. Install them with:\n"
            '  pip install -e ".[web]"',
            file=sys.stderr,
        )
        return 2

    password = os.getenv("NETGUARD_PASSWORD")
    if password is not None and len(password.strip()) < 16:
        print("NETGUARD_PASSWORD requires at least 16 characters", file=sys.stderr)
        return 2
    if args.host not in LOCAL_HOSTS and password:
        print("Warning: use HTTPS via a reverse proxy for remote access.", file=sys.stderr)
    elif args.host not in LOCAL_HOSTS:
        print(
            f"Warning: listening on {args.host}. The dashboard has no login, so anyone who can "
            "reach this address can see your devices and alerts.",
            file=sys.stderr,
        )
    print(f"NetGuard dashboard: http://{args.host}:{args.port}  (API docs: /docs, Ctrl+C to stop)")
    uvicorn.run(create_app(db_path(args)), host=args.host, port=args.port, log_level="warning")
    return 0
