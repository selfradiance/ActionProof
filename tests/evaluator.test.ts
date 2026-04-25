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
  const formSubmitPolicy = loadPolicy(
    "fixtures/policies/form_submit.policy.json"
  );
  const formSubmitPostOnlyPolicy = loadPolicy(
    "fixtures/policies/form_submit_post_only.policy.json"
  );

  it("allows a send_email request when every rule passes", () => {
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

  it("allows approved form_submit to an allowed domain", () => {
    const request = loadRequest(
      "fixtures/requests/form_submit_allowed.request.json"
    );
    const result = evaluateRequest(request, formSubmitPolicy);

    expect(result.decision).toBe("allow");
    expect(result.matchedRule.code).toBe("FORM_SUBMIT_ALLOW");
    expect(result.evaluatedRules).toHaveLength(9);
  });

  it("denies missing approval assertion", () => {
    const request = loadRequest(
      "fixtures/requests/form_submit_missing_approval.request.json"
    );
    const result = evaluateRequest(request, formSubmitPolicy);

    expect(result.decision).toBe("deny");
    expect(result.matchedRule.code).toBe("FORM_SUBMIT_APPROVAL_ASSERTED");
    expect(result.reason).toContain("approvalAsserted");
  });

  it("denies malformed approval assertion", () => {
    const request = loadRequest(
      "fixtures/requests/form_submit_malformed_approval.request.json"
    );
    const result = evaluateRequest(request, formSubmitPolicy);

    expect(result.decision).toBe("deny");
    expect(result.matchedRule.code).toBe("FORM_SUBMIT_APPROVAL_ASSERTED");
    expect(result.reason).toContain("asserted must be true");
  });

  it("denies blocked domain", () => {
    const request = loadRequest(
      "fixtures/requests/form_submit_blocked_domain.request.json"
    );
    const result = evaluateRequest(request, formSubmitPolicy);

    expect(result.decision).toBe("deny");
    expect(result.matchedRule.code).toBe("FORM_SUBMIT_DOMAIN_NOT_BLOCKED");
    expect(result.reason).toContain("explicitly blocked");
  });

  it("denies unlisted domain", () => {
    const request = loadRequest(
      "fixtures/requests/form_submit_unlisted_domain.request.json"
    );
    const result = evaluateRequest(request, formSubmitPolicy);

    expect(result.decision).toBe("deny");
    expect(result.matchedRule.code).toBe("FORM_SUBMIT_DOMAIN_ALLOWED");
    expect(result.reason).toContain('policy.defaultDecision="deny"');
  });

  it("denies blocked field name", () => {
    const request = loadRequest(
      "fixtures/requests/form_submit_blocked_field.request.json"
    );
    const result = evaluateRequest(request, formSubmitPolicy);

    expect(result.decision).toBe("deny");
    expect(result.matchedRule.code).toBe("FORM_SUBMIT_BLOCKED_FIELD_NAMES");
    expect(result.reason).toContain("explicitly blocked");
  });

  it("denies unsupported method", () => {
    const request = loadRequest(
      "fixtures/requests/form_submit_unsupported_method.request.json"
    );
    const result = evaluateRequest(request, formSubmitPostOnlyPolicy);

    expect(result.decision).toBe("deny");
    expect(result.matchedRule.code).toBe("FORM_SUBMIT_METHOD_ALLOWED");
    expect(result.reason).toContain('policy.defaultDecision="deny"');
  });

  it("uses deterministic first-failure order for blocked domain before blocked field", () => {
    const request = requestSchema.parse({
      ...readFixture<Record<string, unknown>>(
        "fixtures/requests/form_submit_blocked_domain.request.json"
      ),
      fields: [
        { name: "password", hasValue: true },
        { name: "email", hasValue: true }
      ]
    });
    const result = evaluateRequest(request, formSubmitPolicy);

    expect(result.decision).toBe("deny");
    expect(result.matchedRule.code).toBe("FORM_SUBMIT_DOMAIN_NOT_BLOCKED");
    expect(result.evaluatedRules.map((rule) => rule.code)).not.toContain(
      "FORM_SUBMIT_BLOCKED_FIELD_NAMES"
    );
  });
});
