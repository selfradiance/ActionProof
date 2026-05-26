import { z } from "zod";

const toolSchema = z.enum(["send_email", "form_submit", "pay_invoice"]);
const formSubmitMethodSchema = z.enum(["POST", "PUT", "PATCH"]);

const emailAddressSchema = z
  .string()
  .email()
  .transform((value) => value.toLowerCase());

const recipientDomainSchema = z
  .string()
  .min(1)
  .transform((value) => value.toLowerCase());

const domainSchema = z
  .string()
  .min(1)
  .transform((value) => value.toLowerCase());

const fieldNameSchema = z
  .string()
  .min(1)
  .transform((value) => value.toLowerCase());

const vendorNameSchema = z.string().trim().min(1);

const spendCategorySchema = z
  .string()
  .trim()
  .min(1)
  .transform((value) => value.toLowerCase());

const currencySchema = z
  .string()
  .trim()
  .regex(/^[A-Za-z]{3}$/)
  .transform((value) => value.toUpperCase());

const positiveSafeIntegerSchema = z
  .number()
  .int()
  .positive()
  .refine((value) => Number.isSafeInteger(value), {
    message: "Number must be a safe integer"
  });

export const approvalAssertionSchema = z
  .object({
    asserted: z.boolean(),
    approver: z.string().trim().min(1),
    approvedAt: z.iso.datetime({ offset: true })
  })
  .strict();

const sendEmailRequestSchema = z
  .object({
    actor: z.string().min(1),
    tool: z.literal("send_email"),
    to: z.array(emailAddressSchema).min(1),
    cc: z.array(emailAddressSchema).optional(),
    subject: z.string(),
    body: z.string(),
    hasAttachments: z.boolean(),
    purpose: z.string().min(1)
  })
  .strict();

const formSubmitRequestSchema = z
  .object({
    tool: z.literal("form_submit"),
    actor: z.string().min(1),
    targetUrl: z.string().refine(
      (value) => {
        try {
          new URL(value);
          return true;
        } catch {
          return false;
        }
      },
      { message: "Invalid URL" }
    ),
    method: formSubmitMethodSchema,
    fields: z
      .array(
        z
          .object({
            name: z.string().min(1),
            hasValue: z.boolean()
          })
          .strict()
      )
      .min(1),
    purpose: z.string().min(1),
    approvalAsserted: approvalAssertionSchema.optional()
  })
  .strict();

const payInvoiceRequestSchema = z
  .object({
    tool: z.literal("pay_invoice"),
    actor: z.string().min(1),
    vendor: vendorNameSchema,
    amount_cents: z.number().finite(),
    currency: currencySchema,
    category: spendCategorySchema,
    invoice_id: z.string().trim().min(1),
    approvalAsserted: z.boolean().optional()
  })
  .strict();

export const requestSchema = z.discriminatedUnion("tool", [
  sendEmailRequestSchema,
  formSubmitRequestSchema,
  payInvoiceRequestSchema
]);

export const policySchema = z
  .object({
    allowedTools: z.array(toolSchema).min(1),
    allowedActorIds: z.array(z.string().min(1)).min(1),
    allowedRecipientDomains: z.array(recipientDomainSchema).min(1),
    blockedRecipients: z.array(emailAddressSchema),
    allowAttachments: z.boolean(),
    maxRecipients: z.number().int().nonnegative(),
    maxSubjectLength: z.number().int().nonnegative(),
    maxBodyChars: z.number().int().nonnegative(),
    allowedPurposes: z.array(z.string().min(1)).min(1),
    formSubmit: z
      .object({
        allowedDomains: z.array(domainSchema).min(1),
        blockedDomains: z.array(domainSchema),
        allowedMethods: z.array(formSubmitMethodSchema).min(1),
        blockedFieldNames: z.array(fieldNameSchema),
        requireApprovalAssertion: z.boolean()
      })
      .strict()
      .optional(),
    payInvoice: z
      .object({
        allowedVendors: z.array(vendorNameSchema).min(1),
        allowedCategories: z.array(spendCategorySchema).min(1),
        allowedCurrencies: z.array(currencySchema).min(1),
        maxAmountCents: positiveSafeIntegerSchema,
        requireApproval: z.boolean()
      })
      .strict()
      .optional(),
    defaultDecision: z.literal("deny")
  })
  .strict();

export type SendEmailRequest = z.infer<typeof sendEmailRequestSchema>;
export type FormSubmitRequest = z.infer<typeof formSubmitRequestSchema>;
export type PayInvoiceRequest = z.infer<typeof payInvoiceRequestSchema>;
export type ActionProofRequest = z.infer<typeof requestSchema>;
export type ActionProofPolicy = z.infer<typeof policySchema>;
export type SendEmailPolicy = ActionProofPolicy;
export type FormSubmitPolicy = NonNullable<ActionProofPolicy["formSubmit"]>;
export type PayInvoicePolicy = NonNullable<ActionProofPolicy["payInvoice"]>;
