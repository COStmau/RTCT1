import logging
from pathlib import Path

LOG_DIR = Path(__file__).resolve().parent / "Logs"
LOG_DIR.mkdir(exist_ok=True)


def create_logger(name, filename, level=logging.INFO):

    logger = logging.getLogger(name)
    logger.setLevel(level)
    logger.propagate = False

    # Prevent duplicate handlers
    if logger.handlers:
        return logger

    formatter = logging.Formatter(
        "%(asctime)s | %(levelname)s | %(message)s"
    )

    file_handler = logging.FileHandler(
        LOG_DIR / filename,
        encoding="utf-8"
    )

    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)

    return logger


response_logger = create_logger(
    "Response",
    "response.log"
)

api_logger = create_logger(
    "Kubernetes_API",
    "kubernetes_api.log"
)