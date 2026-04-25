# Decision Log

## v0.2.0

- Adopted a discriminated-union request schema on `tool` so each proof surface has a distinct validated request shape.
- `approvalAsserted` is structurally checked, not cryptographically verified. ActionProof does not verify approver identity, signatures, tokens, keys, or approval recency.
- Form field values are intentionally excluded from `form_submit` requests to avoid DLP or security-scanner claims.
- Further tool classes require fresh scope review before implementation.
