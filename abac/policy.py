"""The policy decision point. It evaluates attributes without accessing data."""

from dataclasses import dataclass
from enum import IntEnum


POLICY_VERSION = "1"


class Classification(IntEnum):
    INTERNAL = 1
    RESTRICTED = 2


@dataclass(frozen=True)
class Subject:
    id: str
    tenant: str
    region: str
    domains: frozenset[str]
    clearance: Classification
    external: bool


@dataclass(frozen=True)
class Resource:
    domain: str
    classification: Classification
    partner_shareable: bool


@dataclass(frozen=True)
class Request:
    action: str
    table: str
    tenant: str


@dataclass(frozen=True)
class Environment:
    managed_network: bool


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str


def evaluate(
    subject: Subject, resource: Resource | None, request: Request, environment: Environment
) -> Decision:
    if request.action != "read":
        return Decision(False, "unsupported_action")
    if resource is None:
        return Decision(False, "unknown_table")
    if not subject.tenant or subject.tenant != request.tenant:
        return Decision(False, "tenant_mismatch")
    if not subject.region:
        return Decision(False, "missing_region")
    if subject.external and not resource.partner_shareable:
        return Decision(False, "partner_access_disabled")
    if resource.domain not in subject.domains:
        return Decision(False, "domain_not_granted")
    if subject.clearance < resource.classification:
        return Decision(False, "insufficient_clearance")
    if resource.classification == Classification.RESTRICTED and not environment.managed_network:
        return Decision(False, "managed_network_required")
    return Decision(True, "policy_matched")
