import uvicorn

from app.core.config import get_settings
from app.scanners.runner_service import app


def main() -> None:
    settings = get_settings()
    uvicorn.run(
        app,
        host=settings.scanner_runner_host,
        port=settings.scanner_runner_port,
        log_level=settings.log_level.lower(),
    )


if __name__ == "__main__":
    main()
