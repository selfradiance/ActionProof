import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { run } from "../src/cli";

describe("run", () => {
  const tempDirs: string[] = [];

  afterEach(() => {
    vi.restoreAllMocks();

    for (const tempDir of tempDirs.splice(0)) {
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it("evaluates a pay_invoice fixture and writes a JSON decision artifact", async () => {
    const tempDir = mkdtempSync(path.join(os.tmpdir(), "actionproof-"));
    tempDirs.push(tempDir);
    const outputPath = path.join(tempDir, "pay-invoice.decision.json");
    const stdoutChunks: string[] = [];

    vi.spyOn(process.stdout, "write").mockImplementation((chunk) => {
      stdoutChunks.push(String(chunk));
      return true;
    });

    const exitCode = await run([
      "--request",
      "fixtures/requests/pay_invoice_allowed.request.json",
      "--policy",
      "fixtures/policies/pay_invoice.policy.json",
      "--output",
      outputPath
    ]);

    const artifact = JSON.parse(readFileSync(outputPath, "utf8")) as {
      decision: string;
      matchedRule: { code: string };
      request: { tool: string; vendor: string };
    };
    const stdout = stdoutChunks.join("");

    expect(exitCode).toBe(0);
    expect(artifact.decision).toBe("allow");
    expect(artifact.matchedRule.code).toBe("PAY_INVOICE_ALLOW");
    expect(artifact.request).toMatchObject({
      tool: "pay_invoice",
      vendor: "Acme Cloud"
    });
    expect(stdout).toContain("ActionProof v0.3.0");
    expect(stdout).toContain("Decision: ALLOW");
    expect(stdout).toContain("PAY_INVOICE_ALLOW");
  });

  it("rejects output path equal to request input path", async () => {
    const stderrChunks: string[] = [];

    vi.spyOn(process.stderr, "write").mockImplementation((chunk) => {
      stderrChunks.push(String(chunk));
      return true;
    });

    const exitCode = await run([
      "--request",
      "fixtures/requests/pay_invoice_allowed.request.json",
      "--policy",
      "fixtures/policies/pay_invoice.policy.json",
      "--output",
      "fixtures/requests/pay_invoice_allowed.request.json"
    ]);

    expect(exitCode).toBe(2);
    expect(stderrChunks.join("")).toContain(
      "--output must not be the same path as --request"
    );
  });

  it("rejects output path equal to policy input path", async () => {
    const stderrChunks: string[] = [];

    vi.spyOn(process.stderr, "write").mockImplementation((chunk) => {
      stderrChunks.push(String(chunk));
      return true;
    });

    const exitCode = await run([
      "--request",
      "fixtures/requests/pay_invoice_allowed.request.json",
      "--policy",
      "fixtures/policies/pay_invoice.policy.json",
      "--output",
      "fixtures/policies/pay_invoice.policy.json"
    ]);

    expect(exitCode).toBe(2);
    expect(stderrChunks.join("")).toContain(
      "--output must not be the same path as --policy"
    );
  });
});
