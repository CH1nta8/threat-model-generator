# Threat Model Generator

Describe a system in JSON (components, data flows, trust boundaries, data sensitivity). The tool
applies STRIDE rules and writes a Markdown threat model with a Mermaid data-flow diagram that
renders directly on GitHub, plus a mitigation and an OWASP ASVS reference for each threat.

## Run
```bash
python3 -m threatmodel samples/shop_system.json                  # print report
python3 -m threatmodel samples/shop_system.json -o threat_model.md
python3 -m threatmodel samples/shop_system.json --fail-on critical  # CI: exit 1 on critical threats
```
See `samples/sample_threat_model.md` for the output on the sample online shop.

## Describe your own system
Copy `samples/shop_system.json` and edit it. Each component needs `id`, `type`
(external_actor, web_app, api, database, queue, storage, service), and `data`
(public, internal, confidential, restricted). Optional: `exposure`, `auth`, `logs_pii`, `encrypted_at_rest`.
Each flow needs `id`, `source`, `target`, `protocol`, and optional `crosses_trust_boundary`.

## Rules
Element rules: missing auth, password-only login for sensitive data, unencrypted storage, PII in logs,
no audit evidence, no rate limit on public apps, weak authorization for restricted data.
Flow rules: plain HTTP across a trust boundary, unvalidated external input, unauthenticated service traffic.
Adding a rule is one function in `threatmodel/rules.py`.

## Limits
- It only finds threats that match a rule, and only for the components you describe.
- STRIDE is a thinking checklist, not proof that a system is secure.
- Use the output to start a design review with the team.

## Tests
`python3 -m unittest discover -s tests -v` (11 tests)
