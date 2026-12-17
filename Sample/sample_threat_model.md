# Threat model: Online shop (sample)

_Generated 2026-12-17 12:14 UTC by Threat Model Generator (STRIDE, rule-based). Review every threat with the system owner._

A customer web shop with a public API, an admin panel, a payment service and a customer database.

## Summary

Components: 6 · Data flows: 6 · Threats: 16

| Critical | High | Medium | Low |
|---|---|---|---|
| 1 | 7 | 8 | 0 |

## Data-flow diagram

```mermaid
flowchart LR
    customer(["Customer [public]"])
    web["Shop web app [confidential]"]
    api["Orders API [confidential]"]
    admin["Admin panel [restricted]"]
    payments["Payment service [restricted]"]
    db["Customer DB [restricted]"]
    customer -->|https| web
    web -->|https| api
    api -->|tcp| payments
    api -->|internal| db
    customer -. http .-> api
    admin -->|internal| db
```

## Threats

| Severity | STRIDE | Element | Threat | Mitigation | ASVS |
|---|---|---|---|---|---|
| critical | I (Information disclosure) | F5 | Data sent over plain HTTP from customer to api | Use TLS 1.2+ (prefer 1.3) for every flow that crosses a trust boundary. | V9.1.1 / V9.1.2 |
| high | S (Spoofing) | F3 | Unencrypted TCP between api and payments can be spoofed | Use mutual TLS between services or a trusted service mesh. | V9.1 / V13.1 |
| high | E (Elevation of privilege) | admin | Admin panel handles restricted data without strong authorization | Enforce object-level and function-level authorization server-side; test with two accounts (see DiffAuth). | V4.1 / V4.2 |
| high | S (Spoofing) | admin | Admin panel relies on password-only login for sensitive data | Add MFA and account lockout; store passwords with Argon2id or bcrypt. | V2.1.1 / V2.2.1 |
| high | S (Spoofing) | db | Customer DB relies on password-only login for sensitive data | Add MFA and account lockout; store passwords with Argon2id or bcrypt. | V2.1.1 / V2.2.1 |
| high | T (Tampering) | db | Customer DB stores restricted data without encryption at rest | Enable encryption at rest with managed keys and restrict write access. | V6.2 / V6.4 |
| high | I (Information disclosure) | web | Shop web app writes personal data to logs | Redact or hash personal data before logging; set log retention limits. | V7.1.1 / V7.2.1 |
| high | S (Spoofing) | web | Shop web app relies on password-only login for sensitive data | Add MFA and account lockout; store passwords with Argon2id or bcrypt. | V2.1.1 / V2.2.1 |
| medium | T (Tampering) | F1 | Input from Customer can be tampered with in transit or not validated at the boundary | Validate and sanitise all input at the trust boundary; sign or authenticate requests where possible. | V5.1 / V5.3 |
| medium | T (Tampering) | F5 | Input from Customer can be tampered with in transit or not validated at the boundary | Validate and sanitise all input at the trust boundary; sign or authenticate requests where possible. | V5.1 / V5.3 |
| medium | D (Denial of service) | admin | Admin panel is internet-facing without an evidenced rate limit | Add rate limiting, request size limits and timeouts at the edge. | V13.1 / V13.2 |
| medium | R (Repudiation) | admin | Admin panel has no evidence it logs security-relevant actions | Log authentication, authorization decisions and data changes with user id and time. | V7.1 / V7.2 |
| medium | D (Denial of service) | api | Orders API is internet-facing without an evidenced rate limit | Add rate limiting, request size limits and timeouts at the edge. | V13.1 / V13.2 |
| medium | R (Repudiation) | api | Orders API has no evidence it logs security-relevant actions | Log authentication, authorization decisions and data changes with user id and time. | V7.1 / V7.2 |
| medium | D (Denial of service) | web | Shop web app is internet-facing without an evidenced rate limit | Add rate limiting, request size limits and timeouts at the edge. | V13.1 / V13.2 |
| medium | R (Repudiation) | web | Shop web app has no evidence it logs security-relevant actions | Log authentication, authorization decisions and data changes with user id and time. | V7.1 / V7.2 |

## Limits of this model

- Rules are pattern-based on the description you wrote. A threat you don't describe can't be found.
- STRIDE is a checklist for thinking, not proof of coverage.
- Use the output to start a design review with the team, then update the model as the system changes.
