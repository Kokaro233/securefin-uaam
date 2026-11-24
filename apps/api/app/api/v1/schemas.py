from typing import Annotated
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    EmailStr,
    Field,
    SecretStr,
    StringConstraints,
    field_validator,
)


class EmailRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    email: Annotated[EmailStr, Field(max_length=254)]

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        return value.lower()


class IdentityRequest(EmailRequest):
    password: Annotated[SecretStr, Field(min_length=1, max_length=128)]


class RegisterRequest(EmailRequest):
    full_name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=120)]
    password: Annotated[SecretStr, Field(min_length=12, max_length=128)] | None = None


class PublicUser(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    email: EmailStr = Field(validation_alias="email_normalized")
    full_name: str
    email_verified: bool
    role: str


class PageParams(BaseModel):
    model_config = ConfigDict(extra="forbid")

    page: int = Field(default=1, ge=1, le=10000)
    size: int = Field(default=20, ge=1, le=100)


class Page[Item](BaseModel):
    data: list[Item]
    page: int
    size: int
    total: int


class ApiError(BaseModel):
    code: str
    message: str
    request_id: UUID


class ErrorResponse(BaseModel):
    error: ApiError
