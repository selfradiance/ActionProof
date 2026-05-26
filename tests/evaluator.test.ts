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
  const payInvoicePolicy = loadPolicy(
    "fixtures/policies/pay_invoice.policy.json"
  );
  const payInvoiceMissingPolicy = loadPolicy(
    "fixtures/policies/pay_invoice_missing_policy.policy.json"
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

  it("preserves existing send_email and form_submit allow behavior", () => {
    const sendEmailRequest = loadRequest(
      "fixtures/requests/allow-basic.request.json"
    );
    const formSubmitRequest = loadRequest(
      "fixtures/requests/form_submit_allowed.request.json"
    );

    expect(evaluateRequest(sendEmailRequest, baselinePolicy).matchedRule.code).toBe(
      "ALLOW_ALL_RULES_SATISFIED"
    );
    expect(evaluateRequest(formSubmitRequest, formSubmitPolicy).matchedRule.code).toBe(
      "FORM_SUBMIT_ALLOW"
    );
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

  it("allows pay_invoice when vendor, category, currency, amount, and approval satisfy policy", () => {
    const request = loadRequest(
      "fixtures/requests/pay_invoice_allowed.request.json"
    );
    const result = evaluateRequest(request, payInvoicePolicy);

    expect(result.decision).toBe("allow");
    expect(result.matchedRule.code).toBe("PAY_INVOICE_ALLOW");
    expect(result.evaluatedRules.map((rule) => rule.code)).toEqual([
      "PAY_INVOICE_TOOL_ALLOWED",
      "PAY_INVOICE_ACTOR_ALLOWED",
      "PAY_INVOICE_POLICY_PRESENT",
      "PAY_INVOICE_VENDOR_ALLOWED",
      "PAY_INVOICE_CATEGORY_ALLOWED",
      "PAY_INVOICE_CURRENCY_ALLOWED",
      "PAY_INVOICE_AMOUNT_POSITIVE_INTEGER",
      "PAY_INVOICE_AMOUNT_WITHIN_LIMIT",
      "PAY_INVOICE_APPROVAL_ASSERTED",
      "PAY_INVOICE_ALLOW"
    ]);
  });

  it("allows pay_invoice when amount_cents equals maxAmountCents", () => {
    const maxAmountCents = payInvoicePolicy.payInvoice?.maxAmountCents ?? 0;
    const request = requestSchema.parse({
      ...readFixture<Record<string, unknown>>(
        "fixtures/requests/pay_invoice_allowed.request.json"
      ),
      amount_cents: maxAmountCents
    });
    const result = evaluateRequest(request, payInvoicePolicy);

    expect(result.decision).toBe("allow");
    expect(result.matchedRule.code).toBe("PAY_INVOICE_ALLOW");
  });

  it("allows pay_invoice without approvalAsserted when requireApproval is false", () => {
    const { approvalAsserted: _approvalAsserted, ...requestWithoutApproval } =
      readFixture<Record<string, unknown>>(
        "fixtures/requests/pay_invoice_allowed.request.json"
      );
    const rawPolicy = readFixture<Record<string, unknown>>(
      "fixtures/policies/pay_invoice.policy.json"
    );
    const policy = policySchema.parse({
      ...rawPolicy,
      payInvoice: {
        ...(rawPolicy.payInvoice as Record<string, unknown>),
        requireApproval: false
      }
    });
    const request = requestSchema.parse(requestWithoutApproval);
    const result = evaluateRequest(request, policy);

    expect(result.decision).toBe("allow");
    expect(result.matchedRule.code).toBe("PAY_INVOICE_ALLOW");
  });

  it("denies pay_invoice for an unapproved vendor", () => {
    const request = loadRequest(
      "fixtures/requests/pay_invoice_bad_vendor.request.json"
    );
    const result = evaluateRequest(request, payInvoicePolicy);

    expect(result.decision).toBe("deny");
    expect(result.matchedRule.code).toBe("PAY_INVOICE_VENDOR_ALLOWED");
    expect(result.reason).toContain("policy.payInvoice.allowedVendors");
  });

  it("denies pay_invoice for an unapproved category", () => {
    const request = loadRequest(
      "fixtures/requests/pay_invoice_bad_category.request.json"
    );
    const result = evaluateRequest(request, payInvoicePolicy);

    expect(result.decision).toBe("deny");
    expect(result.matchedRule.code).toBe("PAY_INVOICE_CATEGORY_ALLOWED");
    expect(result.reason).toContain("policy.payInvoice.allowedCategories");
  });

  it("denies pay_invoice for an unapproved currency", () => {
    const request = loadRequest(
      "fixtures/requests/pay_invoice_bad_currency.request.json"
    );
    const result = evaluateRequest(request, payInvoicePolicy);

    expect(result.decision).toBe("deny");
    expect(result.matchedRule.code).toBe("PAY_INVOICE_CURRENCY_ALLOWED");
    expect(result.reason).toContain("policy.payInvoice.allowedCurrencies");
  });

  it("denies pay_invoice when amount exceeds maxAmountCents", () => {
    const request = loadRequest(
      "fixtures/requests/pay_invoice_over_limit.request.json"
    );
    const result = evaluateRequest(request, payInvoicePolicy);

    expect(result.decision).toBe("deny");
    expect(result.matchedRule.code).toBe("PAY_INVOICE_AMOUNT_WITHIN_LIMIT");
    expect(result.reason).toContain("policy.payInvoice.maxAmountCents");
  });

  it("denies pay_invoice when amount_cents is not a positive integer", () => {
    const request = loadRequest(
      "fixtures/requests/pay_invoice_zero_amount.request.json"
    );
    const result = evaluateRequest(request, payInvoicePolicy);

    expect(result.decision).toBe("deny");
    expect(result.matchedRule.code).toBe(
      "PAY_INVOICE_AMOUNT_POSITIVE_INTEGER"
    );
    expect(result.reason).toContain("positive safe integer");
  });

  it("denies pay_invoice when amount_cents is fractional", () => {
    const request = requestSchema.parse({
      ...readFixture<Record<string, unknown>>(
        "fixtures/requests/pay_invoice_allowed.request.json"
      ),
      amount_cents: 4800.5
    });
    const result = evaluateRequest(request, payInvoicePolicy);

    expect(result.decision).toBe("deny");
    expect(result.matchedRule.code).toBe(
      "PAY_INVOICE_AMOUNT_POSITIVE_INTEGER"
    );
    expect(result.reason).toContain("positive safe integer");
  });

  it("denies pay_invoice when amount_cents is negative", () => {
    const request = requestSchema.parse({
      ...readFixture<Record<string, unknown>>(
        "fixtures/requests/pay_invoice_allowed.request.json"
      ),
      amount_cents: -1
    });
    const result = evaluateRequest(request, payInvoicePolicy);

    expect(result.decision).toBe("deny");
    expect(result.matchedRule.code).toBe(
      "PAY_INVOICE_AMOUNT_POSITIVE_INTEGER"
    );
    expect(result.reason).toContain("positive safe integer");
  });

  it("denies pay_invoice when amount_cents is not a safe integer", () => {
    const request = requestSchema.parse({
      ...readFixture<Record<string, unknown>>(
        "fixtures/requests/pay_invoice_allowed.request.json"
      ),
      amount_cents: Number.MAX_SAFE_INTEGER + 1
    });
    const result = evaluateRequest(request, payInvoicePolicy);

    expect(result.decision).toBe("deny");
    expect(result.matchedRule.code).toBe(
      "PAY_INVOICE_AMOUNT_POSITIVE_INTEGER"
    );
    expect(result.reason).toContain("positive safe integer");
  });

  it("denies pay_invoice when approval is missing and requireApproval is true", () => {
    const request = loadRequest(
      "fixtures/requests/pay_invoice_missing_approval.request.json"
    );
    const result = evaluateRequest(request, payInvoicePolicy);

    expect(result.decision).toBe("deny");
    expect(result.matchedRule.code).toBe("PAY_INVOICE_APPROVAL_ASSERTED");
    expect(result.reason).toContain("structural assertion only");
  });

  it("denies pay_invoice when policy.payInvoice is missing", () => {
    const request = loadRequest(
      "fixtures/requests/pay_invoice_allowed.request.json"
    );
    const result = evaluateRequest(request, payInvoiceMissingPolicy);

    expect(result.decision).toBe("deny");
    expect(result.matchedRule.code).toBe("PAY_INVOICE_POLICY_PRESENT");
    expect(result.reason).toContain("policy.payInvoice must be configured");
  });

  it("rejects payInvoice policy when maxAmountCents is not a safe integer", () => {
    const rawPolicy = readFixture<Record<string, unknown>>(
      "fixtures/policies/pay_invoice.policy.json"
    );
    const result = policySchema.safeParse({
      ...rawPolicy,
      payInvoice: {
        ...(rawPolicy.payInvoice as Record<string, unknown>),
        maxAmountCents: Number.MAX_SAFE_INTEGER + 1
      }
    });

    expect(result.success).toBe(false);
  });

  it("rejects payInvoice policy with missing required fields", () => {
    const rawPolicy = readFixture<Record<string, unknown>>(
      "fixtures/policies/pay_invoice.policy.json"
    );
    const { maxAmountCents: _maxAmountCents, ...payInvoiceWithoutMax } =
      rawPolicy.payInvoice as Record<string, unknown>;
    const result = policySchema.safeParse({
      ...rawPolicy,
      payInvoice: payInvoiceWithoutMax
    });

    expect(result.success).toBe(false);
  });

  it("rejects payInvoice policy with empty allowlists", () => {
    const rawPolicy = readFixture<Record<string, unknown>>(
      "fixtures/policies/pay_invoice.policy.json"
    );
    const result = policySchema.safeParse({
      ...rawPolicy,
      payInvoice: {
        ...(rawPolicy.payInvoice as Record<string, unknown>),
        allowedVendors: []
      }
    });

    expect(result.success).toBe(false);
  });
});
