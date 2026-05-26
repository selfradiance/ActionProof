import {
  approvalAssertionSchema,
  type ActionProofPolicy,
  type ActionProofRequest,
  type FormSubmitRequest,
  type PayInvoiceRequest,
  type SendEmailRequest
} from "./schemas";

export type Decision = "allow" | "deny";
export type RuleOutcome = "pass" | "fail";
export type RuleField =
  | keyof ActionProofPolicy
  | "allRecipients"
  | "request.subject"
  | "request.body"
  | "request.vendor"
  | "request.category"
  | "request.currency"
  | "request.amount_cents"
  | "request.targetUrl"
  | "request.method"
  | "request.fields"
  | "request.approvalAsserted"
  | "formSubmit.allowedDomains"
  | "formSubmit.blockedDomains"
  | "formSubmit.allowedMethods"
  | "formSubmit.blockedFieldNames"
  | "formSubmit.requireApprovalAssertion"
  | "payInvoice"
  | "payInvoice.allowedVendors"
  | "payInvoice.allowedCategories"
  | "payInvoice.allowedCurrencies"
  | "payInvoice.maxAmountCents"
  | "payInvoice.requireApproval";
export type RuleValue = boolean | number | string | string[] | null;

export interface EvaluatedRule {
  code: string;
  field: RuleField;
  outcome: RuleOutcome;
  message: string;
  matchedValue: RuleValue;
  actualValue: RuleValue;
}

export interface DecisionArtifact {
  decision: Decision;
  reason: string;
  matchedRule: EvaluatedRule;
  evaluatedRules: EvaluatedRule[];
  request: ActionProofRequest;
}

function createRule(
  code: string,
  field: RuleField,
  outcome: RuleOutcome,
  message: string,
  matchedValue: RuleValue,
  actualValue: RuleValue
): EvaluatedRule {
  return {
    code,
    field,
    outcome,
    message,
    matchedValue,
    actualValue
  };
}

function getAllRecipients(request: SendEmailRequest): string[] {
  return [...request.to, ...(request.cc ?? [])];
}

function getRecipientDomain(recipient: string): string {
  return recipient.slice(recipient.lastIndexOf("@") + 1);
}

function parseUrl(value: string): URL | null {
  try {
    return new URL(value);
  } catch {
    return null;
  }
}

function deny(
  request: ActionProofRequest,
  evaluatedRules: EvaluatedRule[],
  code: string,
  field: RuleField,
  message: string,
  matchedValue: RuleValue,
  actualValue: RuleValue
): DecisionArtifact {
  const decisiveRule = createRule(
    code,
    field,
    "fail",
    message,
    matchedValue,
    actualValue
  );

  return {
    decision: "deny",
    reason: decisiveRule.message,
    matchedRule: decisiveRule,
    evaluatedRules: [...evaluatedRules, decisiveRule],
    request
  };
}

function evaluateSendEmailRequest(
  request: SendEmailRequest,
  policy: ActionProofPolicy
): DecisionArtifact {
  const evaluatedRules: EvaluatedRule[] = [];
  const allRecipients = getAllRecipients(request);

  if (!policy.allowedTools.includes(request.tool)) {
    return deny(
      request,
      evaluatedRules,
      "TOOL_NOT_ALLOWED",
      "allowedTools",
      `Tool "${request.tool}" is not listed in policy.allowedTools, so policy.defaultDecision="deny" applies.`,
      request.tool,
      policy.allowedTools
    );
  }

  evaluatedRules.push(
    createRule(
      "ALLOW_TOOL_MATCH",
      "allowedTools",
      "pass",
      `Tool "${request.tool}" is explicitly allowed by policy.allowedTools.`,
      request.tool,
      policy.allowedTools
    )
  );

  if (!policy.allowedActorIds.includes(request.actor)) {
    return deny(
      request,
      evaluatedRules,
      "ACTOR_NOT_ALLOWED",
      "allowedActorIds",
      `Actor "${request.actor}" is not listed in policy.allowedActorIds, so policy.defaultDecision="deny" applies.`,
      request.actor,
      policy.allowedActorIds
    );
  }

  evaluatedRules.push(
    createRule(
      "ALLOW_ACTOR_MATCH",
      "allowedActorIds",
      "pass",
      `Actor "${request.actor}" is explicitly allowed by policy.allowedActorIds.`,
      request.actor,
      policy.allowedActorIds
    )
  );

  const blockedRecipient = allRecipients.find((recipient) =>
    policy.blockedRecipients.includes(recipient)
  );

  if (blockedRecipient) {
    return deny(
      request,
      evaluatedRules,
      "BLOCKED_RECIPIENT",
      "blockedRecipients",
      `Recipient "${blockedRecipient}" is explicitly blocked by policy.blockedRecipients.`,
      blockedRecipient,
      policy.blockedRecipients
    );
  }

  evaluatedRules.push(
    createRule(
      "NO_BLOCKED_RECIPIENT_MATCH",
      "blockedRecipients",
      "pass",
      "No requested recipient matched policy.blockedRecipients.",
      null,
      policy.blockedRecipients
    )
  );

  const recipientWithDisallowedDomain = allRecipients.find((recipient) => {
    const domain = getRecipientDomain(recipient);
    return !policy.allowedRecipientDomains.includes(domain);
  });

  if (recipientWithDisallowedDomain) {
    const domain = getRecipientDomain(recipientWithDisallowedDomain);

    return deny(
      request,
      evaluatedRules,
      "RECIPIENT_DOMAIN_NOT_ALLOWED",
      "allowedRecipientDomains",
      `Recipient domain "${domain}" is not listed in policy.allowedRecipientDomains, so policy.defaultDecision="deny" applies.`,
      domain,
      policy.allowedRecipientDomains
    );
  }

  evaluatedRules.push(
    createRule(
      "ALLOW_RECIPIENT_DOMAINS_MATCH",
      "allowedRecipientDomains",
      "pass",
      "Every recipient domain is explicitly allowed by policy.allowedRecipientDomains.",
      policy.allowedRecipientDomains,
      allRecipients.map(getRecipientDomain)
    )
  );

  if (request.hasAttachments && !policy.allowAttachments) {
    return deny(
      request,
      evaluatedRules,
      "ATTACHMENTS_NOT_ALLOWED",
      "allowAttachments",
      "Attachments are not allowed by policy.allowAttachments.",
      policy.allowAttachments,
      request.hasAttachments
    );
  }

  evaluatedRules.push(
    createRule(
      "ALLOW_ATTACHMENTS_SETTING",
      "allowAttachments",
      "pass",
      request.hasAttachments
        ? "Attachments are present and permitted by policy.allowAttachments."
        : "No attachments are present, so policy.allowAttachments is satisfied.",
      policy.allowAttachments,
      request.hasAttachments
    )
  );

  if (allRecipients.length > policy.maxRecipients) {
    return deny(
      request,
      evaluatedRules,
      "TOO_MANY_RECIPIENTS",
      "maxRecipients",
      `Recipient count ${allRecipients.length} exceeds policy.maxRecipients=${policy.maxRecipients}.`,
      policy.maxRecipients,
      allRecipients.length
    );
  }

  evaluatedRules.push(
    createRule(
      "ALLOW_MAX_RECIPIENTS",
      "maxRecipients",
      "pass",
      `Recipient count ${allRecipients.length} is within policy.maxRecipients=${policy.maxRecipients}.`,
      policy.maxRecipients,
      allRecipients.length
    )
  );

  if (request.subject.length > policy.maxSubjectLength) {
    return deny(
      request,
      evaluatedRules,
      "SUBJECT_TOO_LONG",
      "maxSubjectLength",
      `Subject length ${request.subject.length} exceeds policy.maxSubjectLength=${policy.maxSubjectLength}.`,
      policy.maxSubjectLength,
      request.subject.length
    );
  }

  evaluatedRules.push(
    createRule(
      "ALLOW_MAX_SUBJECT_LENGTH",
      "maxSubjectLength",
      "pass",
      `Subject length ${request.subject.length} is within policy.maxSubjectLength=${policy.maxSubjectLength}.`,
      policy.maxSubjectLength,
      request.subject.length
    )
  );

  if (request.body.length > policy.maxBodyChars) {
    return deny(
      request,
      evaluatedRules,
      "BODY_TOO_LONG",
      "maxBodyChars",
      `Body length ${request.body.length} exceeds policy.maxBodyChars=${policy.maxBodyChars}.`,
      policy.maxBodyChars,
      request.body.length
    );
  }

  evaluatedRules.push(
    createRule(
      "ALLOW_MAX_BODY_CHARS",
      "maxBodyChars",
      "pass",
      `Body length ${request.body.length} is within policy.maxBodyChars=${policy.maxBodyChars}.`,
      policy.maxBodyChars,
      request.body.length
    )
  );

  if (!policy.allowedPurposes.includes(request.purpose)) {
    return deny(
      request,
      evaluatedRules,
      "PURPOSE_NOT_ALLOWED",
      "allowedPurposes",
      `Purpose "${request.purpose}" is not listed in policy.allowedPurposes, so policy.defaultDecision="deny" applies.`,
      request.purpose,
      policy.allowedPurposes
    );
  }

  evaluatedRules.push(
    createRule(
      "ALLOW_PURPOSE_MATCH",
      "allowedPurposes",
      "pass",
      `Purpose "${request.purpose}" is explicitly allowed by policy.allowedPurposes.`,
      request.purpose,
      policy.allowedPurposes
    )
  );

  const decisiveAllowRule = createRule(
    "ALLOW_ALL_RULES_SATISFIED",
    "defaultDecision",
    "pass",
    'All explicit policy checks passed, so the request is allowed instead of falling through to policy.defaultDecision="deny".',
    policy.defaultDecision,
    request.tool
  );

  return {
    decision: "allow",
    reason: decisiveAllowRule.message,
    matchedRule: decisiveAllowRule,
    evaluatedRules: [...evaluatedRules, decisiveAllowRule],
    request
  };
}

function describeApprovalFailure(
  approvalAsserted: FormSubmitRequest["approvalAsserted"]
): string | null {
  const parsed = approvalAssertionSchema.safeParse(approvalAsserted);

  if (!parsed.success) {
    return "approvalAsserted must contain asserted, a non-empty approver, and a valid ISO 8601 approvedAt datetime.";
  }

  if (parsed.data.asserted !== true) {
    return "approvalAsserted.asserted must be true.";
  }

  return null;
}

function evaluateFormSubmitRequest(
  request: FormSubmitRequest,
  policy: ActionProofPolicy
): DecisionArtifact {
  const evaluatedRules: EvaluatedRule[] = [];
  const formPolicy = policy.formSubmit;

  if (!policy.allowedTools.includes(request.tool) || !formPolicy) {
    return deny(
      request,
      evaluatedRules,
      "FORM_SUBMIT_TOOL_ALLOWED",
      "allowedTools",
      `Tool "${request.tool}" must be listed in policy.allowedTools and configured by policy.formSubmit, so policy.defaultDecision="deny" applies.`,
      request.tool,
      policy.allowedTools
    );
  }

  evaluatedRules.push(
    createRule(
      "FORM_SUBMIT_TOOL_ALLOWED",
      "allowedTools",
      "pass",
      `Tool "${request.tool}" is explicitly allowed by policy.allowedTools and configured by policy.formSubmit.`,
      request.tool,
      policy.allowedTools
    )
  );

  if (!policy.allowedActorIds.includes(request.actor)) {
    return deny(
      request,
      evaluatedRules,
      "FORM_SUBMIT_ACTOR_ALLOWED",
      "allowedActorIds",
      `Actor "${request.actor}" is not listed in policy.allowedActorIds, so policy.defaultDecision="deny" applies.`,
      request.actor,
      policy.allowedActorIds
    );
  }

  evaluatedRules.push(
    createRule(
      "FORM_SUBMIT_ACTOR_ALLOWED",
      "allowedActorIds",
      "pass",
      `Actor "${request.actor}" is explicitly allowed by policy.allowedActorIds.`,
      request.actor,
      policy.allowedActorIds
    )
  );

  const targetUrl = parseUrl(request.targetUrl);

  if (!targetUrl) {
    return deny(
      request,
      evaluatedRules,
      "FORM_SUBMIT_URL_VALID",
      "request.targetUrl",
      `Target URL "${request.targetUrl}" is not parseable as a URL.`,
      null,
      request.targetUrl
    );
  }

  evaluatedRules.push(
    createRule(
      "FORM_SUBMIT_URL_VALID",
      "request.targetUrl",
      "pass",
      `Target URL "${request.targetUrl}" is parseable as a URL.`,
      request.targetUrl,
      request.targetUrl
    )
  );

  const targetDomain = targetUrl.hostname.toLowerCase();

  if (formPolicy.blockedDomains.includes(targetDomain)) {
    return deny(
      request,
      evaluatedRules,
      "FORM_SUBMIT_DOMAIN_NOT_BLOCKED",
      "formSubmit.blockedDomains",
      `Target domain "${targetDomain}" is explicitly blocked by policy.formSubmit.blockedDomains.`,
      targetDomain,
      formPolicy.blockedDomains
    );
  }

  evaluatedRules.push(
    createRule(
      "FORM_SUBMIT_DOMAIN_NOT_BLOCKED",
      "formSubmit.blockedDomains",
      "pass",
      `Target domain "${targetDomain}" is not listed in policy.formSubmit.blockedDomains.`,
      targetDomain,
      formPolicy.blockedDomains
    )
  );

  if (!formPolicy.allowedDomains.includes(targetDomain)) {
    return deny(
      request,
      evaluatedRules,
      "FORM_SUBMIT_DOMAIN_ALLOWED",
      "formSubmit.allowedDomains",
      `Target domain "${targetDomain}" is not listed in policy.formSubmit.allowedDomains, so policy.defaultDecision="deny" applies.`,
      targetDomain,
      formPolicy.allowedDomains
    );
  }

  evaluatedRules.push(
    createRule(
      "FORM_SUBMIT_DOMAIN_ALLOWED",
      "formSubmit.allowedDomains",
      "pass",
      `Target domain "${targetDomain}" is explicitly allowed by policy.formSubmit.allowedDomains.`,
      targetDomain,
      formPolicy.allowedDomains
    )
  );

  const fieldNames = request.fields.map((field) => field.name);
  const blockedFieldName = fieldNames.find((fieldName) =>
    formPolicy.blockedFieldNames.includes(fieldName.toLowerCase())
  );

  if (blockedFieldName) {
    return deny(
      request,
      evaluatedRules,
      "FORM_SUBMIT_BLOCKED_FIELD_NAMES",
      "formSubmit.blockedFieldNames",
      `Field name "${blockedFieldName}" is explicitly blocked by policy.formSubmit.blockedFieldNames.`,
      blockedFieldName,
      formPolicy.blockedFieldNames
    );
  }

  evaluatedRules.push(
    createRule(
      "FORM_SUBMIT_BLOCKED_FIELD_NAMES",
      "formSubmit.blockedFieldNames",
      "pass",
      "No requested field name matched policy.formSubmit.blockedFieldNames.",
      null,
      fieldNames
    )
  );

  if (!formPolicy.allowedMethods.includes(request.method)) {
    return deny(
      request,
      evaluatedRules,
      "FORM_SUBMIT_METHOD_ALLOWED",
      "formSubmit.allowedMethods",
      `Method "${request.method}" is not listed in policy.formSubmit.allowedMethods, so policy.defaultDecision="deny" applies.`,
      request.method,
      formPolicy.allowedMethods
    );
  }

  evaluatedRules.push(
    createRule(
      "FORM_SUBMIT_METHOD_ALLOWED",
      "formSubmit.allowedMethods",
      "pass",
      `Method "${request.method}" is explicitly allowed by policy.formSubmit.allowedMethods.`,
      request.method,
      formPolicy.allowedMethods
    )
  );

  if (formPolicy.requireApprovalAssertion) {
    const approvalFailure = describeApprovalFailure(request.approvalAsserted);

    if (approvalFailure) {
      return deny(
        request,
        evaluatedRules,
        "FORM_SUBMIT_APPROVAL_ASSERTED",
        "request.approvalAsserted",
        `${approvalFailure} policy.formSubmit.requireApprovalAssertion=true, so policy.defaultDecision="deny" applies.`,
        true,
        request.approvalAsserted
          ? `asserted=${String(request.approvalAsserted.asserted)}`
          : null
      );
    }
  }

  evaluatedRules.push(
    createRule(
      "FORM_SUBMIT_APPROVAL_ASSERTED",
      "formSubmit.requireApprovalAssertion",
      "pass",
      formPolicy.requireApprovalAssertion
        ? "Required approval assertion is structurally present; approver identity and recency are not verified."
        : "No approval assertion is required by policy.formSubmit.requireApprovalAssertion.",
      formPolicy.requireApprovalAssertion,
      request.approvalAsserted?.approver ?? null
    )
  );

  const decisiveAllowRule = createRule(
    "FORM_SUBMIT_ALLOW",
    "defaultDecision",
    "pass",
    'All form_submit policy checks passed, so the request is allowed instead of falling through to policy.defaultDecision="deny".',
    policy.defaultDecision,
    request.tool
  );

  return {
    decision: "allow",
    reason: decisiveAllowRule.message,
    matchedRule: decisiveAllowRule,
    evaluatedRules: [...evaluatedRules, decisiveAllowRule],
    request
  };
}

function evaluatePayInvoiceRequest(
  request: PayInvoiceRequest,
  policy: ActionProofPolicy
): DecisionArtifact {
  const evaluatedRules: EvaluatedRule[] = [];

  if (!policy.allowedTools.includes(request.tool)) {
    return deny(
      request,
      evaluatedRules,
      "PAY_INVOICE_TOOL_ALLOWED",
      "allowedTools",
      `Tool "${request.tool}" is not listed in policy.allowedTools, so policy.defaultDecision="deny" applies.`,
      request.tool,
      policy.allowedTools
    );
  }

  evaluatedRules.push(
    createRule(
      "PAY_INVOICE_TOOL_ALLOWED",
      "allowedTools",
      "pass",
      `Tool "${request.tool}" is explicitly allowed by policy.allowedTools.`,
      request.tool,
      policy.allowedTools
    )
  );

  if (!policy.allowedActorIds.includes(request.actor)) {
    return deny(
      request,
      evaluatedRules,
      "PAY_INVOICE_ACTOR_ALLOWED",
      "allowedActorIds",
      `Actor "${request.actor}" is not listed in policy.allowedActorIds, so policy.defaultDecision="deny" applies.`,
      request.actor,
      policy.allowedActorIds
    );
  }

  evaluatedRules.push(
    createRule(
      "PAY_INVOICE_ACTOR_ALLOWED",
      "allowedActorIds",
      "pass",
      `Actor "${request.actor}" is explicitly allowed by policy.allowedActorIds.`,
      request.actor,
      policy.allowedActorIds
    )
  );

  const payInvoicePolicy = policy.payInvoice;

  if (!payInvoicePolicy) {
    return deny(
      request,
      evaluatedRules,
      "PAY_INVOICE_POLICY_PRESENT",
      "payInvoice",
      `policy.payInvoice must be configured for "${request.tool}", so policy.defaultDecision="deny" applies.`,
      "payInvoice",
      null
    );
  }

  evaluatedRules.push(
    createRule(
      "PAY_INVOICE_POLICY_PRESENT",
      "payInvoice",
      "pass",
      `policy.payInvoice is configured for "${request.tool}".`,
      "payInvoice",
      "payInvoice"
    )
  );

  if (!payInvoicePolicy.allowedVendors.includes(request.vendor)) {
    return deny(
      request,
      evaluatedRules,
      "PAY_INVOICE_VENDOR_ALLOWED",
      "payInvoice.allowedVendors",
      `Vendor "${request.vendor}" is not listed in policy.payInvoice.allowedVendors, so policy.defaultDecision="deny" applies.`,
      request.vendor,
      payInvoicePolicy.allowedVendors
    );
  }

  evaluatedRules.push(
    createRule(
      "PAY_INVOICE_VENDOR_ALLOWED",
      "payInvoice.allowedVendors",
      "pass",
      `Vendor "${request.vendor}" is explicitly allowed by policy.payInvoice.allowedVendors.`,
      request.vendor,
      payInvoicePolicy.allowedVendors
    )
  );

  if (!payInvoicePolicy.allowedCategories.includes(request.category)) {
    return deny(
      request,
      evaluatedRules,
      "PAY_INVOICE_CATEGORY_ALLOWED",
      "payInvoice.allowedCategories",
      `Category "${request.category}" is not listed in policy.payInvoice.allowedCategories, so policy.defaultDecision="deny" applies.`,
      request.category,
      payInvoicePolicy.allowedCategories
    );
  }

  evaluatedRules.push(
    createRule(
      "PAY_INVOICE_CATEGORY_ALLOWED",
      "payInvoice.allowedCategories",
      "pass",
      `Category "${request.category}" is explicitly allowed by policy.payInvoice.allowedCategories.`,
      request.category,
      payInvoicePolicy.allowedCategories
    )
  );

  if (!payInvoicePolicy.allowedCurrencies.includes(request.currency)) {
    return deny(
      request,
      evaluatedRules,
      "PAY_INVOICE_CURRENCY_ALLOWED",
      "payInvoice.allowedCurrencies",
      `Currency "${request.currency}" is not listed in policy.payInvoice.allowedCurrencies, so policy.defaultDecision="deny" applies.`,
      request.currency,
      payInvoicePolicy.allowedCurrencies
    );
  }

  evaluatedRules.push(
    createRule(
      "PAY_INVOICE_CURRENCY_ALLOWED",
      "payInvoice.allowedCurrencies",
      "pass",
      `Currency "${request.currency}" is explicitly allowed by policy.payInvoice.allowedCurrencies.`,
      request.currency,
      payInvoicePolicy.allowedCurrencies
    )
  );

  if (
    !Number.isInteger(request.amount_cents) ||
    !Number.isSafeInteger(request.amount_cents) ||
    request.amount_cents <= 0
  ) {
    return deny(
      request,
      evaluatedRules,
      "PAY_INVOICE_AMOUNT_POSITIVE_INTEGER",
      "request.amount_cents",
      `amount_cents must be a positive safe integer, so policy.defaultDecision="deny" applies.`,
      "positive safe integer",
      request.amount_cents
    );
  }

  evaluatedRules.push(
    createRule(
      "PAY_INVOICE_AMOUNT_POSITIVE_INTEGER",
      "request.amount_cents",
      "pass",
      `amount_cents ${request.amount_cents} is a positive safe integer.`,
      "positive safe integer",
      request.amount_cents
    )
  );

  if (request.amount_cents > payInvoicePolicy.maxAmountCents) {
    return deny(
      request,
      evaluatedRules,
      "PAY_INVOICE_AMOUNT_WITHIN_LIMIT",
      "payInvoice.maxAmountCents",
      `amount_cents ${request.amount_cents} exceeds policy.payInvoice.maxAmountCents=${payInvoicePolicy.maxAmountCents}.`,
      payInvoicePolicy.maxAmountCents,
      request.amount_cents
    );
  }

  evaluatedRules.push(
    createRule(
      "PAY_INVOICE_AMOUNT_WITHIN_LIMIT",
      "payInvoice.maxAmountCents",
      "pass",
      `amount_cents ${request.amount_cents} is within policy.payInvoice.maxAmountCents=${payInvoicePolicy.maxAmountCents}.`,
      payInvoicePolicy.maxAmountCents,
      request.amount_cents
    )
  );

  if (
    payInvoicePolicy.requireApproval &&
    request.approvalAsserted !== true
  ) {
    return deny(
      request,
      evaluatedRules,
      "PAY_INVOICE_APPROVAL_ASSERTED",
      "request.approvalAsserted",
      `approvalAsserted must be true when policy.payInvoice.requireApproval=true. This is a structural assertion only; policy.defaultDecision="deny" applies.`,
      true,
      request.approvalAsserted ?? null
    );
  }

  evaluatedRules.push(
    createRule(
      "PAY_INVOICE_APPROVAL_ASSERTED",
      "payInvoice.requireApproval",
      "pass",
      payInvoicePolicy.requireApproval
        ? "Required approval assertion is structurally present; identity, signatures, tokens, keys, and recency are not verified."
        : "No approval assertion is required by policy.payInvoice.requireApproval.",
      payInvoicePolicy.requireApproval,
      request.approvalAsserted ?? null
    )
  );

  const decisiveAllowRule = createRule(
    "PAY_INVOICE_ALLOW",
    "defaultDecision",
    "pass",
    'All pay_invoice policy checks passed, so the request is allowed instead of falling through to policy.defaultDecision="deny".',
    policy.defaultDecision,
    request.tool
  );

  return {
    decision: "allow",
    reason: decisiveAllowRule.message,
    matchedRule: decisiveAllowRule,
    evaluatedRules: [...evaluatedRules, decisiveAllowRule],
    request
  };
}

export function evaluateRequest(
  request: ActionProofRequest,
  policy: ActionProofPolicy
): DecisionArtifact {
  switch (request.tool) {
    case "send_email":
      return evaluateSendEmailRequest(request, policy);
    case "form_submit":
      return evaluateFormSubmitRequest(request, policy);
    case "pay_invoice":
      return evaluatePayInvoiceRequest(request, policy);
  }
}
