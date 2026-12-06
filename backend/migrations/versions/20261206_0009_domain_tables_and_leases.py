"""Add test_runs distributed lease columns and dedicated domain/outbox/artifact tables.

Revision ID: 20261206_0009
Revises: 20261206_0008
Create Date: 2026-12-06
"""

from alembic import op
import sqlalchemy as sa

revision = "20261206_0009"
down_revision = "20261206_0008"
branch_labels = None
depends_on = None


def _column_names(inspector: sa.Inspector, table_name: str) -> set[str]:
    if table_name not in inspector.get_table_names():
        return set()
    return {col["name"] for col in inspector.get_columns(table_name)}


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing_tables = set(inspector.get_table_names())

    run_cols = _column_names(inspector, "test_runs")
    if run_cols:
        run_indexes = {idx["name"] for idx in inspector.get_indexes("test_runs") if idx.get("name")}
        with op.batch_alter_table("test_runs") as batch_op:
            if "claimed_by" not in run_cols:
                batch_op.add_column(sa.Column("claimed_by", sa.String(80), nullable=True))
            if "lease_expires_at" not in run_cols:
                batch_op.add_column(sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=True))
            if "heartbeat_at" not in run_cols:
                batch_op.add_column(sa.Column("heartbeat_at", sa.DateTime(timezone=True), nullable=True))
            if "ix_test_runs_lease_expires_at" not in run_indexes:
                batch_op.create_index("ix_test_runs_lease_expires_at", ["lease_expires_at"], unique=False)

    if "gateway_decisions" not in existing_tables:
        op.create_table(
            "gateway_decisions",
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("organization_id", sa.String(128), nullable=False, index=True),
            sa.Column("application_name", sa.String(200), nullable=False),
            sa.Column("action", sa.String(32), nullable=False, index=True),
            sa.Column("severity", sa.String(32), nullable=False),
            sa.Column("risk_score", sa.Integer(), nullable=False, default=0),
            sa.Column("matched_technique", sa.String(120), nullable=True),
            sa.Column("vector_similarity", sa.Float(), nullable=False, default=0.0),
            sa.Column("prompt_sha256", sa.String(64), nullable=False, default=""),
            sa.Column("correlation_id", sa.String(80), nullable=False, index=True),
            sa.Column("latency_ms", sa.Float(), nullable=False, default=0.0),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, index=True),
        )

    if "security_incidents" not in existing_tables:
        op.create_table(
            "security_incidents",
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("organization_id", sa.String(128), nullable=False, index=True),
            sa.Column("source_type", sa.String(40), nullable=False),
            sa.Column("source_id", sa.String(80), nullable=False, index=True),
            sa.Column("application", sa.String(200), nullable=False),
            sa.Column("category", sa.String(80), nullable=False),
            sa.Column("severity", sa.String(32), nullable=False),
            sa.Column("enforcement_action", sa.String(40), nullable=False),
            sa.Column("status", sa.String(32), nullable=False, default="Open"),
            sa.Column("correlation_id", sa.String(80), nullable=False, index=True),
            sa.Column("detected_at", sa.DateTime(timezone=True), nullable=False, index=True),
        )

    if "audit_outbox_events" not in existing_tables:
        op.create_table(
            "audit_outbox_events",
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("event_type", sa.String(80), nullable=False, index=True),
            sa.Column("organization_id", sa.String(128), nullable=False, index=True),
            sa.Column("correlation_id", sa.String(80), nullable=False, index=True),
            sa.Column("payload_json", sa.JSON(), nullable=False),
            sa.Column("status", sa.String(32), nullable=False, default="pending", index=True),
            sa.Column("attempts", sa.Integer(), nullable=False, default=0),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, index=True),
            sa.Column("dispatched_at", sa.DateTime(timezone=True), nullable=True),
        )

    if "model_artifacts" not in existing_tables:
        op.create_table(
            "model_artifacts",
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("org_id", sa.String(128), nullable=False, index=True),
            sa.Column("artifact_type", sa.String(64), nullable=False),
            sa.Column("model_family", sa.String(64), nullable=False),
            sa.Column("version", sa.String(64), nullable=False),
            sa.Column("storage_uri", sa.String(512), nullable=False),
            sa.Column("sha256", sa.String(64), nullable=False),
            sa.Column("hmac_signature", sa.String(128), nullable=False),
            sa.Column("manifest_json", sa.JSON(), nullable=False),
            sa.Column("is_active", sa.Boolean(), nullable=False, default=False, index=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, index=True),
        )


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing_tables = set(inspector.get_table_names())

    for tbl in (
        "model_artifacts",
        "audit_outbox_events",
        "security_incidents",
        "gateway_decisions",
    ):
        if tbl in existing_tables:
            op.drop_table(tbl)

    run_cols = _column_names(inspector, "test_runs")
    if run_cols:
        lease_cols = {"heartbeat_at", "lease_expires_at", "claimed_by"}
        indexes_to_drop = [
            idx["name"]
            for idx in inspector.get_indexes("test_runs")
            if idx.get("name") and (set(idx.get("column_names") or []) & lease_cols)
        ]
        with op.batch_alter_table("test_runs") as batch_op:
            for idx_name in indexes_to_drop:
                batch_op.drop_index(idx_name)
            for col in ("heartbeat_at", "lease_expires_at", "claimed_by"):
                if col in run_cols:
                    batch_op.drop_column(col)
