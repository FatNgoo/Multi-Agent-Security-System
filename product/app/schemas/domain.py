from typing import Literal
from pydantic import BaseModel, Field, field_validator, model_validator

Severity = Literal["unknown", "informational", "low", "medium", "high", "critical"]
Confidence = Literal["low", "medium", "high"]


class GroundedClaim(BaseModel):
    statement: str = Field(min_length=1, max_length=1000)
    claim_type: Literal["observation", "hypothesis", "reference", "action"]
    evidence_ids: list[str] = Field(default_factory=list, max_length=30)
    knowledge_ref_ids: list[str] = Field(default_factory=list, max_length=20)


class CitedOutput(BaseModel):
    knowledge_ref_ids: list[str] = Field(default_factory=list, max_length=20)
    claims: list[GroundedClaim] = Field(default_factory=list, max_length=12)

    @model_validator(mode="after")
    def claim_references(self):
        for claim in self.claims:
            if not set(claim.knowledge_ref_ids) <= set(self.knowledge_ref_ids) or not set(claim.evidence_ids) <= set(self.evidence_ids):
                raise ValueError("Claim citations must be listed on the assessment or action")
            if claim.claim_type == "observation" and not claim.evidence_ids:
                raise ValueError("Observation requires evidence")
            if claim.claim_type == "reference" and not claim.knowledge_ref_ids:
                raise ValueError("Reference requires knowledge")
        return self


class HypothesisProposal(BaseModel):
    statement: str = Field(min_length=1, max_length=1000)
    check: Literal["encoded_powershell", "remote_mshta", "certutil_download"]
    evidence_ids: list[str] = Field(min_length=1, max_length=10)
    benign_explanation: str = Field(min_length=1, max_length=1000)
    next_evidence: str = Field(min_length=1, max_length=1000)


class Assessment(CitedOutput):
    """LLM narrative stays a reviewable hypothesis with validated references."""
    text: str = Field(max_length=4000)
    evidence_ids: list[str] = Field(max_length=30)
    limitations: list[str] = Field(default_factory=list, max_length=10)
    hypotheses: list[HypothesisProposal] = Field(default_factory=list, max_length=4)


class ResponseStep(CitedOutput):
    title: str = Field(min_length=1, max_length=160)
    action: str = Field(min_length=1, max_length=1000)
    condition: str = Field(min_length=1, max_length=500)
    verification: str = Field(min_length=1, max_length=500)
    evidence_ids: list[str] = Field(min_length=1, max_length=30)


class ResponsePlan(BaseModel):
    summary: str = Field(min_length=1, max_length=1500)
    steps: list[ResponseStep] = Field(min_length=1, max_length=8)
    limitations: list[str] = Field(default_factory=list, max_length=8)


    @field_validator("limitations", mode="before")
    @classmethod
    def one_limitation_as_list(cls, value):
        # DeepSeek JSON mode sometimes emits a single sentence instead of a one-item list.
        if isinstance(value, str) and value.strip():
            return [value]
        return value


class AlertUpdate(BaseModel):
    status: Literal["new", "closed"]
    note: str = Field(default="", max_length=1000)
    action_ids: list[str] = Field(default_factory=list, max_length=8)
    history_version: int | None = Field(default=None, ge=0)
    actor: str = Field(default="local analyst", min_length=1, max_length=100)


class ReviewUpdate(BaseModel):
    severity: Severity | None = None
    recommendation_id: str | None = None
    recommendation_status: Literal["pending", "in_progress", "completed", "skipped"] | None = None
    note: str = Field(min_length=1, max_length=1000)
    actor: str = Field(default="local analyst", min_length=1, max_length=100)


class CaseRiskReview(BaseModel):
    severity: Severity | None
    confidence: Confidence
    note: str = Field(min_length=1, max_length=1000, pattern=r"\S")
