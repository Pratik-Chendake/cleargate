"""Deterministic policy evaluation engine with strict action precedence."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from app.policies.schemas import PolicyAction, PolicyResponse, PolicyRuleSchema

ACTION_PRECEDENCE: dict[PolicyAction, int] = {
    "BLOCK": 6,
    "REQUIRE_APPROVAL": 5,
    "REDACT": 4,
    "MASK_LAST4": 3,
    "PSEUDONYMIZE": 2,
    "ALLOW": 1,
}

# Mapping from high-level policy action to concrete worker RedactionDecision action.
WORKER_ACTION_MAP: dict[PolicyAction, Literal["REDACT", "MASK_LAST4", "PSEUDONYMIZE", "IGNORE"]] = {
    "BLOCK": "REDACT",
    "REQUIRE_APPROVAL": "REDACT",
    "REDACT": "REDACT",
    "MASK_LAST4": "MASK_LAST4",
    "PSEUDONYMIZE": "PSEUDONYMIZE",
    "ALLOW": "IGNORE",
}


@dataclass(frozen=True, slots=True)
class EntityPolicyInput:
    """Zero-PII entity attributes evaluated by PolicyEngine."""

    entity_id: str
    entity_type: str
    confidence: float
    doc_category: str
    user_action_override: Literal["REDACT", "MASK_LAST4", "PSEUDONYMIZE", "IGNORE"] | None = None


@dataclass(frozen=True, slots=True)
class EntityPolicyResolution:
    """Resolved policy action for a single entity."""

    entity_id: str
    policy_action: PolicyAction
    worker_action: Literal["REDACT", "MASK_LAST4", "PSEUDONYMIZE", "IGNORE"]
    matched_rule_index: int | None


@dataclass(frozen=True, slots=True)
class DocumentPolicyEvaluation:
    """Aggregated policy evaluation result for a sanitization request."""

    gate_decision: Literal["ALLOW_PROCEED", "REQUIRE_APPROVAL", "BLOCK"]
    winning_action: PolicyAction
    resolutions: dict[str, EntityPolicyResolution]


def pick_higher_precedence(a: PolicyAction, b: PolicyAction) -> PolicyAction:
    """Return the action with strictly higher precedence."""
    return a if ACTION_PRECEDENCE[a] >= ACTION_PRECEDENCE[b] else b


class PolicyEngine:
    """Evaluates privacy policies with strict BLOCK > REQUIRE_APPROVAL > REDACT > MASK_LAST4 > PSEUDONYMIZE > ALLOW precedence."""

    def evaluate_document(
        self,
        *,
        policy: PolicyResponse,
        entities: list[EntityPolicyInput],
        aadhaar_mode: Literal["mask_last4", "redact"] = "mask_last4",
    ) -> DocumentPolicyEvaluation:
        resolutions: dict[str, EntityPolicyResolution] = {}
        winning_action: PolicyAction = "ALLOW"

        for entity in entities:
            resolved = self.evaluate_entity(
                policy=policy, entity=entity, aadhaar_mode=aadhaar_mode
            )
            resolutions[entity.entity_id] = resolved
            winning_action = pick_higher_precedence(winning_action, resolved.policy_action)

        if winning_action == "BLOCK":
            gate: Literal["ALLOW_PROCEED", "REQUIRE_APPROVAL", "BLOCK"] = "BLOCK"
        elif winning_action == "REQUIRE_APPROVAL":
            gate = "REQUIRE_APPROVAL"
        else:
            gate = "ALLOW_PROCEED"

        return DocumentPolicyEvaluation(
            gate_decision=gate,
            winning_action=winning_action,
            resolutions=resolutions,
        )

    def evaluate_entity(
        self,
        *,
        policy: PolicyResponse,
        entity: EntityPolicyInput,
        aadhaar_mode: Literal["mask_last4", "redact"] = "mask_last4",
    ) -> EntityPolicyResolution:
        normalized_type = entity.entity_type.strip().upper()
        matched_actions: list[tuple[PolicyAction, int]] = []

        for idx, rule in enumerate(policy.rules):
            if self._rule_matches(rule, normalized_type, entity.confidence, entity.doc_category):
                matched_actions.append((rule.action, idx))

        if matched_actions:
            best_action, best_idx = max(
                matched_actions, key=lambda pair: ACTION_PRECEDENCE[pair[0]]
            )
        else:
            best_action = policy.default_action
            best_idx = -1

        # Aadhaar invariant: never allow PSEUDONYMIZE; apply configured aadhaar_mode unless blocked/approval.
        if normalized_type == "AADHAAR":
            if best_action == "PSEUDONYMIZE":
                best_action = "MASK_LAST4" if aadhaar_mode == "mask_last4" else "REDACT"
            if aadhaar_mode == "redact" and best_action == "MASK_LAST4":
                best_action = "REDACT"

        # User override may adjust non-blocking/non-approval actions (except Aadhaar PSEUDONYMIZE).
        if best_action not in {"BLOCK", "REQUIRE_APPROVAL"} and entity.user_action_override:
            override = entity.user_action_override
            if normalized_type == "AADHAAR" and override == "PSEUDONYMIZE":
                override = "MASK_LAST4" if aadhaar_mode == "mask_last4" else "REDACT"
            worker_action = override
        else:
            worker_action = WORKER_ACTION_MAP[best_action]

        return EntityPolicyResolution(
            entity_id=entity.entity_id,
            policy_action=best_action,
            worker_action=worker_action,
            matched_rule_index=best_idx if best_idx >= 0 else None,
        )

    @staticmethod
    def _rule_matches(
        rule: PolicyRuleSchema,
        entity_type: str,
        confidence: float,
        doc_category: str,
    ) -> bool:
        rule_type = rule.entity_type.strip().upper()
        if rule_type not in {"*", "ALL", entity_type}:
            return False
        if confidence < rule.min_confidence:
            return False
        if rule.doc_categories:
            normalized_cats = {c.strip().lower() for c in rule.doc_categories}
            if doc_category.strip().lower() not in normalized_cats:
                return False
        return True
