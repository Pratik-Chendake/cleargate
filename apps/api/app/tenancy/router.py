"""FastAPI router for /orgs endpoints matching contracts/openapi.yaml."""

from collections.abc import Callable
from dataclasses import dataclass
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Request, status

from app.tenancy.context import TenancyError, TenantContext
from app.tenancy.rbac import Role
from app.tenancy.schemas import (
    InvitationAcceptRequest,
    InvitationAcceptResponse,
    InvitationCreate,
    InvitationResponse,
    MemberListResponse,
    OrganizationCreate,
    OrganizationResponse,
    OrganizationUpdate,
)
from app.tenancy.service import TenancyService


@dataclass(frozen=True, slots=True)
class AuthenticatedPrincipal:
    """Identity extracted from a verified access JWT for tenancy routes."""

    user_id: UUID
    email: str
    org_id: UUID | None
    role: Role | None
    mfa_enabled: bool
    mfa_verified: bool
    request_id: str = ""


PrincipalResolver = Callable[[Request], AuthenticatedPrincipal]


def create_tenancy_router(
    tenancy_service: TenancyService,
    resolve_principal: PrincipalResolver,
) -> APIRouter:
    """Build the /orgs FastAPI APIRouter with injected TenancyService and principal resolver."""
    router = APIRouter(prefix="/orgs", tags=["organizations"])

    def _get_principal(request: Request) -> AuthenticatedPrincipal:
        return resolve_principal(request)

    def _get_tenant_ctx(
        principal: Annotated[AuthenticatedPrincipal, Depends(_get_principal)],
    ) -> TenantContext:
        return tenancy_service.resolve_user_context(
            user_id=principal.user_id,
            org_id=principal.org_id,
            mfa_verified=principal.mfa_verified,
            request_id=principal.request_id,
        )

    @router.post(
        "",
        response_model=OrganizationResponse,
        status_code=status.HTTP_201_CREATED,
        summary="Create organization workspace",
    )
    def create_organization(
        payload: OrganizationCreate,
        principal: Annotated[AuthenticatedPrincipal, Depends(_get_principal)],
    ) -> OrganizationResponse:
        return tenancy_service.create_organization(
            creator_user_id=principal.user_id,
            creator_email=principal.email,
            creator_mfa_enabled=principal.mfa_enabled,
            payload=payload,
        )

    @router.get(
        "/current",
        response_model=OrganizationResponse,
        status_code=status.HTTP_200_OK,
        summary="Get active organization workspace",
    )
    def get_current_organization(
        ctx: Annotated[TenantContext, Depends(_get_tenant_ctx)],
    ) -> OrganizationResponse:
        return tenancy_service.get_current_organization(ctx)

    @router.patch(
        "/current",
        response_model=OrganizationResponse,
        status_code=status.HTTP_200_OK,
        summary="Update retention TTLs & compliance defaults",
    )
    def update_current_organization(
        payload: OrganizationUpdate,
        ctx: Annotated[TenantContext, Depends(_get_tenant_ctx)],
    ) -> OrganizationResponse:
        return tenancy_service.update_current_organization(ctx, payload)

    @router.get(
        "/members",
        response_model=MemberListResponse,
        status_code=status.HTTP_200_OK,
        summary="List workspace members",
    )
    def list_members(
        ctx: Annotated[TenantContext, Depends(_get_tenant_ctx)],
    ) -> MemberListResponse:
        return tenancy_service.list_members(ctx)

    @router.post(
        "/invitations",
        response_model=InvitationResponse,
        status_code=status.HTTP_201_CREATED,
        summary="Invite workspace member",
    )
    def invite_member(
        payload: InvitationCreate,
        ctx: Annotated[TenantContext, Depends(_get_tenant_ctx)],
    ) -> InvitationResponse:
        return tenancy_service.invite_member(ctx, payload)

    @router.post(
        "/invitations/accept",
        response_model=InvitationAcceptResponse,
        status_code=status.HTTP_200_OK,
        summary="Accept workspace invitation",
    )
    def accept_invitation(
        payload: InvitationAcceptRequest,
        principal: Annotated[AuthenticatedPrincipal, Depends(_get_principal)],
    ) -> InvitationAcceptResponse:
        if not principal.email:
            raise TenancyError(
                "Authenticated account email is required to accept an invitation.",
                code="TENANCY_EMAIL_MISSING",
                status_code=400,
            )
        return tenancy_service.accept_invitation(
            user_id=principal.user_id,
            user_email=principal.email,
            user_mfa_enabled=principal.mfa_enabled,
            payload=payload,
        )

    return router
