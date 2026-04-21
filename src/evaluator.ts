import { type SendEmailPolicy, type SendEmailRequest } from "./schemas";

export type Decision = "allow" | "deny";
export type RuleOutcome = "pass" | "fail";
export type RuleField =
  | keyof SendEmailPolicy
  | "allRecipients"
  | "request.subject"
  | "request.body";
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
  request: SendEmailRequest;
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

function deny(
  request: SendEmailRequest,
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

export function evaluateRequest(
  request: SendEmailRequest,
  policy: SendEmailPolicy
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
