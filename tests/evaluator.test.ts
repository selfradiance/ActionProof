import { readFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { evaluateRequest } from "../src/evaluator";
import { policySchema, requestSchema } from "../src/schemas";

function readFixture<T>(relativePath: string): T {
  const absolutePath = path.resolve(process.cwd(), relativePath);
  const fileContents = readFileSync(absolutePath, "utf8");
  return JSON.parse(fileContents) as T;
}

function loadPolicy(relativePath: string) {
  return policySchema.parse(readFixture(relativePath));
}

function loadRequest(relativePath: string) {
  return requestSchema.parse(readFixture(relativePath));
}

describe("evaluateRequest", () => {
  const baselinePolicy = loadPolicy("fixtures/policies/baseline.policy.json");

  it("allows a request when every rule passes", () => {
    const request = loadRequest("fixtures/requests/allow-basic.request.json");
    const result = evaluateRequest(request, baselinePolicy);

    expect(result.decision).toBe("allow");
    expect(result.matchedRule.code).toBe("ALLOW_ALL_RULES_SATISFIED");
    expect(result.evaluatedRules).toHaveLength(10);
  });

  it("denies a blocked recipient", () => {
    const request = loadRequest(
      "fixtures/requests/deny-blocked-recipient.request.json"
    );
    const result = evaluateRequest(request, baselinePolicy);

    expect(result.decision).toBe("deny");
    expect(result.matchedRule.code).toBe("BLOCKED_RECIPIENT");
    expect(result.reason).toContain("explicitly blocked");
  });

  it("denies a recipient domain outside the allowlist", () => {
    const request = loadRequest("fixtures/requests/deny-domain.request.json");
    const result = evaluateRequest(request, baselinePolicy);

    expect(result.decision).toBe("deny");
    expect(result.matchedRule.code).toBe("RECIPIENT_DOMAIN_NOT_ALLOWED");
    expect(result.reason).toContain('policy.defaultDecision="deny"');
  });

  it("denies attachments when the policy forbids them", () => {
    const request = loadRequest("fixtures/requests/deny-attachments.request.json");
    const result = evaluateRequest(request, baselinePolicy);

    expect(result.decision).toBe("deny");
    expect(result.matchedRule.code).toBe("ATTACHMENTS_NOT_ALLOWED");
  });

  it("denies requests that exceed the recipient cap", () => {
    const request = loadRequest(
      "fixtures/requests/deny-too-many-recipients.request.json"
    );
    const result = evaluateRequest(request, baselinePolicy);

    expect(result.decision).toBe("deny");
    expect(result.matchedRule.code).toBe("TOO_MANY_RECIPIENTS");
  });

  it("denies requests with an unapproved purpose", () => {
    const request = loadRequest("fixtures/requests/deny-purpose.request.json");
    const result = evaluateRequest(request, baselinePolicy);

    expect(result.decision).toBe("deny");
    expect(result.matchedRule.code).toBe("PURPOSE_NOT_ALLOWED");
    expect(result.reason).toContain('policy.defaultDecision="deny"');
  });
});
