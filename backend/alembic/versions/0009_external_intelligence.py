"""Persist OSV and CISA KEV intelligence and refresh requests.

Revision ID: 0009_external_intelligence
Revises: 0008_vulnerability_intelligence
Create Date: 2026-12-03
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0009_external_intelligence"
down_revision: Union[str, None] = "0008_vulnerability_intelligence"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "osv_package_version_cache",
        sa.Column("cache_key", sa.String(length=64), nullable=False),
        sa.Column("ecosystem", sa.String(length=64), nullable=False),
        sa.Column("package_name", sa.String(length=1024), nullable=False),
        sa.Column("version", sa.String(length=1024), nullable=False),
        sa.Column("vulnerabilities", sa.JSON(), nullable=False),
        sa.Column("details_complete", sa.Boolean(), nullable=False),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("retry_after_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error_code", sa.String(length=100), nullable=True),
        sa.PrimaryKeyConstraint("cache_key"),
        sa.UniqueConstraint(
            "ecosystem",
            "package_name",
            "version",
            name="uq_osv_package_version_cache_query",
        ),
    )
    op.create_index(
        "ix_osv_package_version_cache_expiry",
        "osv_package_version_cache",
        ["expires_at"],
    )
    op.create_table(
        "osv_vulnerabilities",
        sa.Column("vulnerability_id", sa.String(length=128), nullable=False),
        sa.Column("aliases", sa.JSON(), nullable=False),
        sa.Column("summary", sa.Text(), nullable=True),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("modified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("references", sa.JSON(), nullable=False),
        sa.Column("affected", sa.JSON(), nullable=False),
        sa.Column("raw_record", sa.JSON(), nullable=False),
        sa.Column("source_url", sa.String(length=512), nullable=False),
        sa.Column("fetched_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("vulnerability_id"),
    )
    op.create_table(
        "cisa_kev_vulnerabilities",
        sa.Column("cve_id", sa.String(length=32), nullable=False),
        sa.Column("vendor_project", sa.String(length=512), nullable=False),
        sa.Column("product", sa.String(length=512), nullable=False),
        sa.Column("vulnerability_name", sa.String(length=1024), nullable=False),
        sa.Column("date_added", sa.Date(), nullable=False),
        sa.Column("short_description", sa.Text(), nullable=False),
        sa.Column("required_action", sa.Text(), nullable=False),
        sa.Column("due_date", sa.Date(), nullable=True),
        sa.Column("known_ransomware_campaign_use", sa.String(length=32), nullable=False),
        sa.Column("notes", sa.Text(), nullable=False),
        sa.Column("cwes", sa.JSON(), nullable=False),
        sa.Column("catalog_version", sa.String(length=64), nullable=False),
        sa.Column("catalog_timestamp", sa.DateTime(timezone=True), nullable=False),
        sa.Column("source_url", sa.String(length=512), nullable=False),
        sa.PrimaryKeyConstraint("cve_id"),
    )
    op.create_table(
        "intelligence_sync_states",
        sa.Column("provider", sa.String(length=32), nullable=False),
        sa.Column("next_sync_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_attempt_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_success_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error_code", sa.String(length=100), nullable=True),
        sa.Column("etag", sa.String(length=512), nullable=True),
        sa.Column("last_modified", sa.String(length=128), nullable=True),
        sa.Column("catalog_version", sa.String(length=64), nullable=True),
        sa.Column("catalog_timestamp", sa.DateTime(timezone=True), nullable=True),
        sa.Column("record_count", sa.Integer(), nullable=True),
        sa.Column("payload_sha256", sa.String(length=64), nullable=True),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("provider"),
    )
    op.create_table(
        "intelligence_refresh_requests",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("provider", sa.String(length=32), nullable=False),
        sa.Column("request_source", sa.String(length=16), nullable=False),
        sa.Column("requested_by_tenant_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("requested_by_user_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("scan_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("state", sa.String(length=16), nullable=False),
        sa.Column("attempt_count", sa.Integer(), nullable=False),
        sa.Column("max_attempts", sa.Integer(), nullable=False),
        sa.Column(
            "available_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("publish_attempts", sa.Integer(), nullable=False),
        sa.Column("last_error_code", sa.String(length=100), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "provider IN ('OSV', 'CISA_KEV')",
            name="ck_intelligence_refresh_requests_provider",
        ),
        sa.CheckConstraint(
            "request_source IN ('MANUAL', 'SCHEDULED', 'SCAN')",
            name="ck_intelligence_refresh_requests_source",
        ),
        sa.CheckConstraint(
            "state IN ('QUEUED', 'RUNNING', 'RETRYING', 'COMPLETED', 'FAILED')",
            name="ck_intelligence_refresh_requests_state",
        ),
        sa.ForeignKeyConstraint(
            ["requested_by_tenant_id"],
            ["tenants.id"],
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["requested_by_user_id"],
            ["users.id"],
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["scan_id"],
            ["vulnerability_scans.id"],
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "scan_id",
            "provider",
            name="uq_intelligence_refresh_requests_scan_provider",
        ),
    )
    op.create_index(
        "ix_intelligence_refresh_requests_dispatch",
        "intelligence_refresh_requests",
        ["state", "published_at", "available_at"],
    )
    op.create_index(
        "ix_intelligence_refresh_requests_provider_state",
        "intelligence_refresh_requests",
        ["provider", "state"],
    )
    op.create_table(
        "vulnerability_finding_intelligence",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("finding_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("provider", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("matched_ids", sa.JSON(), nullable=False),
        sa.Column("evidence", sa.JSON(), nullable=False),
        sa.Column("source_url", sa.String(length=512), nullable=True),
        sa.Column("catalog_version", sa.String(length=64), nullable=True),
        sa.Column("source_updated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("stale", sa.Boolean(), nullable=False),
        sa.CheckConstraint(
            "provider IN ('OSV', 'CISA_KEV')",
            name="ck_vulnerability_finding_intelligence_provider",
        ),
        sa.CheckConstraint(
            "status IN ('MATCHED', 'NO_MATCH', 'NOT_LISTED', 'NOT_QUERIED', 'UNAVAILABLE')",
            name="ck_vulnerability_finding_intelligence_status",
        ),
        sa.ForeignKeyConstraint(
            ["finding_id"],
            ["scan_vulnerability_findings.id"],
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "finding_id",
            "provider",
            name="uq_vulnerability_finding_intelligence_finding_provider",
        ),
    )
    op.create_index(
        "ix_vulnerability_finding_intelligence_provider_status",
        "vulnerability_finding_intelligence",
        ["provider", "status"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_vulnerability_finding_intelligence_provider_status",
        table_name="vulnerability_finding_intelligence",
    )
    op.drop_table("vulnerability_finding_intelligence")
    op.drop_index(
        "ix_intelligence_refresh_requests_provider_state",
        table_name="intelligence_refresh_requests",
    )
    op.drop_index(
        "ix_intelligence_refresh_requests_dispatch",
        table_name="intelligence_refresh_requests",
    )
    op.drop_table("intelligence_refresh_requests")
    op.drop_table("intelligence_sync_states")
    op.drop_table("cisa_kev_vulnerabilities")
    op.drop_table("osv_vulnerabilities")
    op.drop_index(
        "ix_osv_package_version_cache_expiry",
        table_name="osv_package_version_cache",
    )
    op.drop_table("osv_package_version_cache")
