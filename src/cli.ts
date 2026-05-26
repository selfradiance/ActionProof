#!/usr/bin/env node

import { mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { ZodError } from "zod";
import { evaluateRequest } from "./evaluator";
import { policySchema, requestSchema } from "./schemas";

const USAGE = `ActionProof v0.3.0

Usage:
  actionproof --request <path> --policy <path> [--output <path>]

Options:
  --request  Path to the request JSON file
  --policy   Path to the policy JSON file
  --output   Path for the decision artifact JSON file
  --help     Show this message
`;

interface CliOptions {
  requestPath: string;
  policyPath: string;
  outputPath: string;
}

class CliUsageError extends Error {}

function formatZodError(error: ZodError): string {
  return error.issues
    .map((issue) => {
      const pathLabel = issue.path.length > 0 ? issue.path.join(".") : "(root)";
      return `- ${pathLabel}: ${issue.message}`;
    })
    .join("\n");
}

function requireValue(flag: string, value: string | undefined): string {
  if (!value) {
    throw new CliUsageError(`Missing value for ${flag}.`);
  }

  return value;
}

function parseArgs(argv: string[]): CliOptions {
  const parsed: Partial<CliOptions> = {};

  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];

    switch (arg) {
      case "--request":
        parsed.requestPath = requireValue(arg, argv[index + 1]);
        index += 1;
        break;
      case "--policy":
        parsed.policyPath = requireValue(arg, argv[index + 1]);
        index += 1;
        break;
      case "--output":
        parsed.outputPath = requireValue(arg, argv[index + 1]);
        index += 1;
        break;
      case "--help":
      case "-h":
        process.stdout.write(USAGE);
        process.exit(0);
      default:
        throw new CliUsageError(`Unknown argument: ${arg}`);
    }
  }

  if (!parsed.requestPath || !parsed.policyPath) {
    throw new CliUsageError("Both --request and --policy are required.");
  }

  return {
    requestPath: path.resolve(parsed.requestPath),
    policyPath: path.resolve(parsed.policyPath),
    outputPath: path.resolve(
      parsed.outputPath ?? path.join(process.cwd(), "actionproof-decision.json")
    )
  };
}

function assertOutputDoesNotOverwriteInput(options: CliOptions): void {
  if (options.outputPath === options.requestPath) {
    throw new CliUsageError("--output must not be the same path as --request.");
  }

  if (options.outputPath === options.policyPath) {
    throw new CliUsageError("--output must not be the same path as --policy.");
  }
}

async function readJsonFile(filePath: string): Promise<unknown> {
  const fileContents = await readFile(filePath, "utf8");
  return JSON.parse(fileContents);
}

export async function run(argv: string[]): Promise<number> {
  try {
    const options = parseArgs(argv);
    assertOutputDoesNotOverwriteInput(options);
    const rawRequest = await readJsonFile(options.requestPath);
    const rawPolicy = await readJsonFile(options.policyPath);
    const request = requestSchema.parse(rawRequest);
    const policy = policySchema.parse(rawPolicy);
    const artifact = evaluateRequest(request, policy);

    await mkdir(path.dirname(options.outputPath), { recursive: true });
    await writeFile(
      options.outputPath,
      `${JSON.stringify(artifact, null, 2)}\n`,
      "utf8"
    );

    process.stdout.write(
      [
        "ActionProof v0.3.0",
        `Decision: ${artifact.decision.toUpperCase()}`,
        `Rule: ${artifact.matchedRule.code} (${artifact.matchedRule.field})`,
        `Reason: ${artifact.reason}`,
        `Artifact: ${options.outputPath}`
      ].join("\n") + "\n"
    );

    return artifact.decision === "allow" ? 0 : 1;
  } catch (error) {
    if (error instanceof CliUsageError) {
      process.stderr.write(`${error.message}\n\n${USAGE}`);
      return 2;
    }

    if (error instanceof ZodError) {
      process.stderr.write(`Schema validation failed:\n${formatZodError(error)}\n`);
      return 2;
    }

    if (error instanceof SyntaxError) {
      process.stderr.write(`Invalid JSON input: ${error.message}\n`);
      return 2;
    }

    const message =
      error instanceof Error ? error.message : "Unknown runtime error.";
    process.stderr.write(`ActionProof failed: ${message}\n`);
    return 2;
  }
}

if (require.main === module) {
  void run(process.argv.slice(2)).then((exitCode) => {
    process.exit(exitCode);
  });
}
