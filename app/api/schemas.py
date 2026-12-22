from pydantic import BaseModel, Field


class LookupRequest(BaseModel):
    sha256: str = Field(pattern=r"^[0-9a-fA-F]{64}$")
    file_name: str = Field(default="unknown", max_length=255)
