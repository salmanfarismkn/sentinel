from datetime import datetime
from enum import Enum
from typing import Any
from uuid import UUID

from pydantic import Field, StrictBool, StrictFloat, StrictInt, StrictStr, field_validator, model_validator

from app.schemas.common import APIModel


class PolicyAction(str, Enum):
    PASS = "PASS"
    WARN = "WARN"
    BLOCK = "BLOCK"


class PolicyField(str, Enum):
    SEVERITY = "severity"
    KEV_LISTED = "kev_listed"
    RISK_SCORE = "risk_score"
    FINDING_TYPE = "finding_type"
    SECRET_DETECTED = "secret_detected"
    CONTAINER_MISCONFIGURATION = "container_misconfiguration"
    DEPENDENCY_ANOMALY = "dependency_anomaly"
    PROVENANCE_VERIFIED = "provenance_verified"


class PolicyOperator(str, Enum):
    EQUALS = "equals"
    NOT_EQUALS = "not_equals"
    GREATER_THAN = "greater_than"
    GREATER_THAN_OR_EQUAL = "greater_than_or_equal"
    LESS_THAN = "less_than"
    LESS_THAN_OR_EQUAL = "less_than_or_equal"
    IN = "in"
    NOT_IN = "not_in"


PolicyScalar = StrictStr | StrictFloat | StrictInt | StrictBool


class PolicyCondition(APIModel):
    field: PolicyField
    operator: PolicyOperator
    value: PolicyScalar | list[PolicyScalar]

    @model_validator(mode="after")
    def validate_condition_types(self) -> "PolicyCondition":
        boolean_fields = {
            PolicyField.KEV_LISTED,
            PolicyField.SECRET_DETECTED,
            PolicyField.CONTAINER_MISCONFIGURATION,
            PolicyField.DEPENDENCY_ANOMALY,
            PolicyField.PROVENANCE_VERIFIED,
        }
        numeric_fields = {PolicyField.RISK_SCORE}
        operators = (
            {PolicyOperator.EQUALS, PolicyOperator.NOT_EQUALS, PolicyOperator.IN, PolicyOperator.NOT_IN}
            if self.field in boolean_fields or self.field not in numeric_fields
            else {
                PolicyOperator.EQUALS,
                PolicyOperator.NOT_EQUALS,
                PolicyOperator.GREATER_THAN,
                PolicyOperator.GREATER_THAN_OR_EQUAL,
                PolicyOperator.LESS_THAN,
                PolicyOperator.LESS_THAN_OR_EQUAL,
                PolicyOperator.IN,
                PolicyOperator.NOT_IN,
            }
        )
        if self.operator not in operators:
            raise ValueError(f"Operator {self.operator.value} is not valid for {self.field.value}")
        values = self.value if isinstance(self.value, list) else [self.value]
        if not values:
            raise ValueError("Membership conditions require at least one value")
        if self.field in boolean_fields and any(type(value) is not bool for value in values):
            raise ValueError(f"{self.field.value} requires boolean values")
        if self.field in numeric_fields:
            for value in values:
                if isinstance(value, bool) or not isinstance(value, (int, float)):
                    raise ValueError("risk_score requires numeric values")
                if not 0 <= value <= 100:
                    raise ValueError("risk_score values must be between 0 and 100")
        if self.field in {PolicyField.SEVERITY, PolicyField.FINDING_TYPE} and any(
            not isinstance(value, str) for value in values
        ):
            raise ValueError(f"{self.field.value} requires string values")
        if self.field == PolicyField.SEVERITY and any(
            value.upper() not in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "NEGLIGIBLE", "UNKNOWN"}
            for value in values
        ):
            raise ValueError("severity must be a supported normalized severity")
        if self.field == PolicyField.FINDING_TYPE and any(
            value not in {
                "vulnerability",
                "secret",
                "container_vulnerability",
                "container_misconfiguration",
                "dependency_anomaly",
            }
            for value in values
        ):
            raise ValueError("finding_type must be a supported normalized finding type")
        return self


class PolicyRule(APIModel):
    id: str = Field(min_length=1, max_length=100, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")
    condition: PolicyCondition
    action: PolicyAction
    on_missing: PolicyAction = PolicyAction.WARN


class PolicyDefinition(APIModel):
    name: str = Field(min_length=1, max_length=120)
    rules: list[PolicyRule] = Field(min_length=1, max_length=200)

    @field_validator("name")
    @classmethod
    def name_not_blank(cls, value: str) -> str:
        normalized = value.strip()
        if not normalized:
            raise ValueError("Policy name must not be blank")
        return normalized

    @model_validator(mode="after")
    def unique_rule_ids(self) -> "PolicyDefinition":
        rule_ids = [rule.id for rule in self.rules]
        if len(set(rule_ids)) != len(rule_ids):
            raise ValueError("Policy rule IDs must be unique")
        return self


class PolicyVersionResponse(APIModel):
    id: UUID
    policy_id: UUID
    version: int
    definition: PolicyDefinition
    created_by_user_id: UUID | None
    created_at: datetime


class PolicyResponse(APIModel):
    id: UUID
    tenant_id: UUID
    name: str
    latest_version: int
    active: bool
    created_at: datetime
    updated_at: datetime


class PolicyListResponse(APIModel):
    policies: list[PolicyResponse]


class PolicyExceptionCreateRequest(APIModel):
    rule_id: str = Field(min_length=1, max_length=100)
    repository_id: UUID | None = None
    finding_id: UUID | None = None
    justification: str = Field(min_length=8, max_length=2000)
    expires_at: datetime

    @model_validator(mode="after")
    def validate_exception(self) -> "PolicyExceptionCreateRequest":
        if self.expires_at.tzinfo is None or self.expires_at.utcoffset() is None:
            raise ValueError("expires_at must include a timezone")
        if len(self.justification.strip()) < 8:
            raise ValueError("A justification must contain at least 8 non-whitespace characters")
        return self


class PolicyExceptionResponse(APIModel):
    id: UUID
    policy_id: UUID
    rule_id: str
    repository_id: UUID | None
    finding_id: UUID | None
    justification: str
    expires_at: datetime
    revoked_at: datetime | None
    created_by_user_id: UUID | None
    created_at: datetime


class PolicyExceptionListResponse(APIModel):
    exceptions: list[PolicyExceptionResponse]


class PolicyEvaluationRequest(APIModel):
    policy_id: UUID
    version: int | None = Field(default=None, ge=1)
    container_scan_id: UUID | None = None


class PolicyDecisionResponse(APIModel):
    id: UUID
    tenant_id: UUID
    repository_id: UUID
    scan_id: UUID
    container_scan_id: UUID | None
    commit_sha: str
    policy_id: UUID
    policy_version: int
    decision: PolicyAction
    triggered_rules: list[dict[str, Any]]
    rejected_evidence: list[dict[str, Any]]
    relevant_findings: list[dict[str, Any]]
    evaluated_at: datetime
    evaluation_source: str = "MANUAL"


class PolicyDecisionListResponse(APIModel):
    total: int
    limit: int
    offset: int
    decisions: list[PolicyDecisionResponse]
