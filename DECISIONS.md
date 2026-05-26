# Decision Log

## v0.3.0

- Added exactly one third proof surface: `pay_invoice`.
- `pay_invoice` evaluates local JSON spend intent only; it does not execute payment, connect to payment rails, parse invoices, or verify invoice authenticity.
- `pay_invoice.approvalAsserted` is a structural boolean only. ActionProof does not verify human identity, signatures, tokens, keys, or approval recency.
- The deterministic `pay_invoice` rule order is tool, actor, policy presence, vendor, category, currency, positive integer amount, amount limit, approval assertion, then allow.
- Further tool classes still require fresh scope review before implementation.

## v0.2.0

- Adopted a discriminated-union request schema on `tool` so each proof surface has a distinct validated request shape.
- `approvalAsserted` is structurally checked, not cryptographically verified. ActionProof does not verify approver identity, signatures, tokens, keys, or approval recency.
- Form field values are intentionally excluded from `form_submit` requests to avoid DLP or security-scanner claims.
- Further tool classes require fresh scope review before implementation.
