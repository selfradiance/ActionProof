# ActionProof

ActionProof is a narrow local TypeScript CLI that proves whether a credentialed `send_email` request should be allowed before execution.

Given a request JSON file and a policy JSON file, it decides `allow` or `deny` locally in a fixed rule order and returns the exact decisive rule, reason, and a machine-readable decision artifact. There is no LLM in the critical path and no network calls in product behavior.

## What ActionProof Proves

ActionProof is a pre-execution governance gate, not an execution verifier. Its claim is intentionally small and honest: before a credentialed `send_email` request would run, explicit machine-readable policy can deterministically decide whether that request is permitted.

It does **not** prove that the tool executed, that the side effect happened, or that a broader agent system is secure.

## Current Proof Surface

`v0.1.0` locks the proof surface to one tool only:

- `send_email`

That narrow surface is intentional. ActionProof is not a general policy engine, broad DLP layer, policy orchestration layer, or full agent framework. This repo currently demonstrates deterministic pre-execution policy evaluation for one credentialed tool request type.

## What It Does

ActionProof reads:

1. a request JSON file
2. a policy JSON file

It then:

- validates both files with Zod
- evaluates the request in a fixed rule order
- returns `allow` or `deny`
- includes the exact decisive rule code and reason
- prints readable terminal output
- writes a machine-readable JSON decision artifact

## What It Does Not Do

`v0.1.0` does **not** do any of the following:

- execute the tool or send real email
- verify what happened after execution
- call external APIs
- talk to Gmail
- use MCP
- integrate with AgentGate
- put an LLM in the critical path
- claim to "secure all agents"
- provide sandboxing
- act as DLP
- orchestrate broad policy across many tools

## Request Shape

```json
{
  "actor": "ops-bot",
  "tool": "send_email",
  "to": ["alice@example.com"],
  "cc": ["vendor.contact@vendor.test"],
  "subject": "Status update",
  "body": "Deployment completed successfully.",
  "hasAttachments": false,
  "purpose": "status_update"
}
```

## Policy Shape

```json
{
  "allowedTools": ["send_email"],
  "allowedActorIds": ["ops-bot", "support-agent-1"],
  "allowedRecipientDomains": ["example.com", "vendor.test"],
  "blockedRecipients": ["ceo@example.com"],
  "allowAttachments": false,
  "maxRecipients": 3,
  "maxSubjectLength": 120,
  "maxBodyChars": 500,
  "allowedPurposes": ["status_update", "customer_support"],
  "defaultDecision": "deny"
}
```

## Deterministic Evaluation Order

Rules run in this exact order:

1. `allowedTools`
2. `allowedActorIds`
3. `blockedRecipients`
4. `allowedRecipientDomains`
5. `allowAttachments`
6. `maxRecipients`
7. `maxSubjectLength`
8. `maxBodyChars`
9. `allowedPurposes`

If every check passes, the request is allowed. If any check fails, the first failing rule becomes the decisive rule. If a request is not explicitly covered by the allow conditions, `defaultDecision: "deny"` is what wins.

## CLI Usage

Build first:

```bash
npm install
npm run build
```

Run with explicit paths:

```bash
node dist/cli.js \
  --request fixtures/requests/allow-basic.request.json \
  --policy fixtures/policies/baseline.policy.json \
  --output ./allow-basic.decision.json
```

If `--output` is omitted, ActionProof writes `./actionproof-decision.json`.

## Exit Codes

- `0` = allow
- `1` = deny
- `2` = invalid input or runtime error

## Scripts

- `npm test`
- `npm run typecheck`
- `npm run build`

## Fixtures

Sample request and policy files live in `fixtures/`.
