import enum
from datetime import datetime
from typing import Any
import uuid

from sqlalchemy import DateTime, Enum, ForeignKey, JSON, String, UniqueConstraint, func
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.types import Uuid

from app.db.base import Base


class GitHubCredentialType(str, enum.Enum):
    PERSONAL_ACCESS_TOKEN = "personal_access_token"


class GitHubWebhookDeliveryState(str, enum.Enum):
    ACCEPTED = "accepted"
    IGNORED = "ignored"


class GitHubConnection(Base):
    __tablename__ = "github_connections"
    __table_args__ = (
        UniqueConstraint("tenant_id", name="uq_github_connections_tenant_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False
    )
    credential_type: Mapped[GitHubCredentialType] = mapped_column(
        Enum(
            GitHubCredentialType,
            name="github_credential_type",
            native_enum=False,
            create_constraint=True,
            values_callable=lambda values: [value.value for value in values],
        ),
        nullable=False,
        default=GitHubCredentialType.PERSONAL_ACCESS_TOKEN,
    )
    encrypted_token: Mapped[str] = mapped_column(String(2048), nullable=False)
    github_user_id: Mapped[str] = mapped_column(String(64), nullable=False)
    github_login: Mapped[str] = mapped_column(String(255), nullable=False)
    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )


class GitHubWebhookDelivery(Base):
    __tablename__ = "github_webhook_deliveries"

    delivery_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    action: Mapped[str | None] = mapped_column(String(64), nullable=True)
    repository_external_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    state: Mapped[GitHubWebhookDeliveryState] = mapped_column(
        Enum(
            GitHubWebhookDeliveryState,
            name="github_webhook_delivery_state",
            native_enum=False,
            create_constraint=True,
            values_callable=lambda values: [value.value for value in values],
        ),
        nullable=False,
    )
    scan_job_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("scan_jobs.id", ondelete="SET NULL"), nullable=True
    )
    event_metadata: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), index=True
    )


class GitHubDeliveryScanJob(Base):
    __tablename__ = "github_delivery_scan_jobs"

    delivery_id: Mapped[str] = mapped_column(
        String(128),
        ForeignKey("github_webhook_deliveries.delivery_id", ondelete="CASCADE"),
        primary_key=True,
    )
    scan_job_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("scan_jobs.id", ondelete="CASCADE"),
        primary_key=True,
    )
