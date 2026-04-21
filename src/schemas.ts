import { z } from "zod";

const emailAddressSchema = z
  .string()
  .email()
  .transform((value) => value.toLowerCase());

const recipientDomainSchema = z
  .string()
  .min(1)
  .transform((value) => value.toLowerCase());

export const requestSchema = z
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

export const policySchema = z
  .object({
    allowedTools: z.array(z.literal("send_email")).min(1),
    allowedActorIds: z.array(z.string().min(1)).min(1),
    allowedRecipientDomains: z.array(recipientDomainSchema).min(1),
    blockedRecipients: z.array(emailAddressSchema),
    allowAttachments: z.boolean(),
    maxRecipients: z.number().int().nonnegative(),
    maxSubjectLength: z.number().int().nonnegative(),
    maxBodyChars: z.number().int().nonnegative(),
    allowedPurposes: z.array(z.string().min(1)).min(1),
    defaultDecision: z.literal("deny")
  })
  .strict();

export type SendEmailRequest = z.infer<typeof requestSchema>;
export type SendEmailPolicy = z.infer<typeof policySchema>;
