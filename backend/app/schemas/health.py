from typing import Literal

from pydantic import BaseModel


class HealthResponse(BaseModel):
    status: Literal["ok", "not_ready"]
    dependencies: dict[str, Literal["ok", "unavailable"]] | None = None
