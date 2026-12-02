---
title: "Use maintained OIDC verification for Login.gov client authentication"
description: "GSA fork decision for narrow RSA client assertions and maintained OIDC identity verification"
status: draft
tier: 2
last_updated: "2026-12-02"
decision_status: accepted
nist_controls: ["IA-2", "IA-5", "SI-10", "SC-8", "SC-13", "CM-3", "SA-11"]
---

# Use maintained OIDC verification for Login.gov client authentication

## Status and decision makers

Design accepted by the requesting GSA operator on 2026-12-02 through the
GSA-local design-review process. Implementation is in progress; this record is
draft until implementation review and required verification complete. This is
not an upstream merged Obot Design Proposal, independent human code approval,
ATO determination, or deployment authorization. Drafted with OpenCode AI
assistance; impact level and ATO relevance require responsible human confirmation.

The local design and durable work register are maintained in the separate
GSA-TTS/mcp-server-hub checkout at cloudgov/LOGIN-GOV-PROVIDER-DESIGN.md and
cloudgov/TRACKED-WORK.md (CG-20–CG-24). Private security evidence is not copied
into this implementation record.

## Context and decision drivers

The archived tools integration is not a sustainable base for the Login.gov
provider. The maintained generic OIDC implementation lacks Login.gov RSA
private_key_jwt client authentication. We need minimal fork-specific behavior
without duplicating token verification or introducing custom cryptography.

Drivers are maintained verification, isolated per-login nonce state, explicit
verified identity, stable session/configuration contracts, and verifiable build
artifacts. Existing provider wrappers must not change behavior unintentionally.

## Considered options

- Continue extending archived tools: rejected as an unsupported maintenance base.
- Copy the legacy Login.gov token verifier: rejected in favor of maintained
  issuer/audience/signature verification and rotating key-set handling.
- Add a narrow Login.gov adapter over maintained OIDC: selected.
- Introduce a general custom-provider constructor: unnecessary for this scope.

## Decision

Register Login.gov through the existing provider dispatch. Reuse generic OIDC
code exchange/session construction and verifier libraries. Use the existing
go-jose/v4 library for RS256 client assertions with RSA keys of at least 2048
bits, registered client ID as issuer/subject, exact token-endpoint audience,
fresh random JWT ID, and a 60-second lifetime. Do not fall back to client secrets.

Explicitly enable nonce verification using callback/session state rather than
provider-instance mutable nonce fields. Require the configured Login.gov issuer,
client audience, RS256 signatures and applicable expiry validation. Fetch verified
userinfo with bounded requests and bind its subject to the verified ID token.
Normalize email before domain authorization. No refresh-token exchange is allowed;
expired sessions require fresh authorization.

Discover Login.gov signing keys dynamically, supporting multiple keys and rotation.
Application assertion certificates are registered separately. Preserve the GSA
PUBJWK_URL compatibility name in the wrapper, make it optional, and reject supplied
values that do not match the selected environment's discovered Login.gov certs URL.
Preserve the logingov_ PostgreSQL prefix and wrapper identity/endpoint contracts.

## Consequences and verification

The adapter reduces verifier duplication but adds maintained fork responsibilities
and coordinated provider/Obot packaging changes. Strict validation may reject
previously accepted misconfiguration. ACR values request assurance and do not
independently establish a particular IAL/AAL.

Required evidence includes assertion/error tests, callback issuer/audience/signature/
algorithm/nonce/email rejection, concurrent login isolation, rotating JWKS tests,
PostgreSQL and legacy-session compatibility, inspectable binary/image scans,
CI and independent human review, and actual Login.gov sandbox authentication,
logout, and expired-session reauthentication. Workspace tests do not establish
immutable production dependencies. Discovery/JWKS requests now retain the
Login.gov-specific 10-second, no-redirect HTTP client without changing generic
provider defaults. Operator-local uncached race tests cover discovery timeout,
redirect rejection, and remote JWKS client retention, including an actual key
request. The full OAuth race suite passed after this hardening; internal OIDC
race tests and the pinned linter passed after the final test-fixture edit. These
results are local verification evidence, not CI, independent human review, or
live Login.gov acceptance. Those remaining gates are tracked under CG-21–CG-24.

No deployment follows from accepting this decision. Any publication, dependency
revision adoption, or deployment requires separate authorization. Rollback must
preserve stored identity/configuration and may not weaken validation or select
an unapproved image. Human review must confirm the final implementation matches
this accepted design; material deviations require a follow-up design decision.
