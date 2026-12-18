"""Immutable versioned PolicyService and built-in compliance presets."""

from __future__ import annotations

import threading
import uuid
from datetime import UTC, datetime
from typing import Protocol
from uuid import UUID

from app.core.errors import NotFoundError
from app.core.pagination import paginate_keyset
from app.policies.schemas import CreatePolicyRequest, PolicyResponse, PolicyRuleSchema


def default_preset_rules() -> list[PolicyRuleSchema]:
    """Default India DPDP / UIDAI compliant ruleset."""
    return [
        PolicyRuleSchema(entity_type="PRIVATE_KEY", action="BLOCK"),
        PolicyRuleSchema(entity_type="PASSWORD", action="BLOCK"),
        PolicyRuleSchema(entity_type="CVV", action="BLOCK"),
        PolicyRuleSchema(entity_type="AADHAAR", action="MASK_LAST4"),
        PolicyRuleSchema(entity_type="PAN", action="REDACT"),
        PolicyRuleSchema(entity_type="GSTIN", action="MASK_LAST4"),
        PolicyRuleSchema(entity_type="BANK_ACCOUNT", action="REDACT"),
        PolicyRuleSchema(entity_type="CREDIT_CARD", action="REDACT"),
        PolicyRuleSchema(entity_type="MOBILE_IN", action="REDACT"),
        PolicyRuleSchema(entity_type="EMAIL", action="PSEUDONYMIZE"),
        PolicyRuleSchema(entity_type="PERSON", action="PSEUDONYMIZE"),
    ]


class PolicyRepository(Protocol):
    """Persistence contract for immutable versioned privacy policies."""

    def list_policies(self, organization_id: UUID) -> list[PolicyResponse]: ...

    def get_policy(self, organization_id: UUID, policy_id: UUID) -> PolicyResponse | None: ...

    def create_policy(
        self,
        *,
        organization_id: UUID,
        actor_user_id: UUID,
        req: CreatePolicyRequest,
    ) -> PolicyResponse: ...


class InMemoryPolicyRepository:
    """Thread-safe immutable policy store with automatic per-org preset seeding."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._policies_by_org: dict[UUID, dict[UUID, PolicyResponse]] = {}

    def _ensure_presets(self, organization_id: UUID) -> dict[UUID, PolicyResponse]:
        org_policies = self._policies_by_org.get(organization_id)
        if org_policies is not None:
            return org_policies
        now = datetime.now(UTC)
        preset_id = uuid.uuid5(organization_id, "preset:INDIA_DPDP:v1")
        preset = PolicyResponse(
            id=preset_id,
            organization_id=organization_id,
            name="India DPDP Standard",
            version=1,
            description="Built-in DPDP / UIDAI default redaction and masking policy",
            compliance_profile="INDIA_DPDP",
            default_action="REDACT",
            rules=default_preset_rules(),
            is_system_preset=True,
            created_by=None,
            created_at=now,
        )
        org_policies = {preset.id: preset}
        self._policies_by_org[organization_id] = org_policies
        return org_policies

    def list_policies(self, organization_id: UUID) -> list[PolicyResponse]:
        with self._lock:
            org_policies = self._ensure_presets(organization_id)
            return list(org_policies.values())

    def get_policy(self, organization_id: UUID, policy_id: UUID) -> PolicyResponse | None:
        with self._lock:
            org_policies = self._ensure_presets(organization_id)
            return org_policies.get(policy_id)

    def create_policy(
        self,
        *,
        organization_id: UUID,
        actor_user_id: UUID,
        req: CreatePolicyRequest,
    ) -> PolicyResponse:
        with self._lock:
            org_policies = self._ensure_presets(organization_id)
            existing_versions = [
                p.version
                for p in org_policies.values()
                if p.name.strip().lower() == req.name.strip().lower()
            ]
            next_version = (max(existing_versions) + 1) if existing_versions else 1
            policy = PolicyResponse(
                id=uuid.uuid4(),
                organization_id=organization_id,
                name=req.name.strip(),
                version=next_version,
                description=req.description,
                compliance_profile=req.compliance_profile,
                default_action=req.default_action,
                rules=list(req.rules),
                is_system_preset=False,
                created_by=actor_user_id,
                created_at=datetime.now(UTC),
            )
            org_policies[policy.id] = policy
            return policy


class PolicyService:
    """Service layer for immutable privacy policies."""

    def __init__(self, repo: PolicyRepository) -> None:
        self._repo = repo

    def list_policies(
        self,
        *,
        organization_id: UUID,
        cursor: str | None = None,
        limit: int = 25,
    ) -> tuple[list[PolicyResponse], str | None]:
        policies = self._repo.list_policies(organization_id)
        return paginate_keyset(
            policies,
            cursor=cursor,
            limit=limit,
            key_fn=lambda p: (p.created_at, str(p.id)),
            descending=True,
        )

    def get_policy_or_raise(self, *, organization_id: UUID, policy_id: UUID) -> PolicyResponse:
        policy = self._repo.get_policy(organization_id, policy_id)
        if policy is None:
            raise NotFoundError("Privacy policy not found", code="POLICY_NOT_FOUND")
        return policy

    def create_policy(
        self,
        *,
        organization_id: UUID,
        actor_user_id: UUID,
        req: CreatePolicyRequest,
    ) -> PolicyResponse:
        return self._repo.create_policy(
            organization_id=organization_id,
            actor_user_id=actor_user_id,
            req=req,
        )
