import asyncio

from .config import Config
from .server import start


def main() -> None:
    try:
        asyncio.run(start(Config()))
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
