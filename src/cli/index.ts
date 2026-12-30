#!/usr/bin/env node
import { diffBoxes, fromAST, hashAST } from "../ast/canonical.js";
import type { IntentBoxAST } from "../ast/types.js";
import { INTENTBOX_AST_JSON_SCHEMA, validateASTSchema } from "../ast/schema.js";
import { verify } from "../algebra/verify.js";

interface NodeFsPromisesLike {
  readFile(path: string, encoding: "utf8"): Promise<string>;
}

interface NodeProcessLike {
  readonly argv: readonly string[];
  readonly stdout: { write(chunk: string): boolean };
  readonly stderr: { write(chunk: string): boolean };
  exitCode?: number;
}

const USAGE = `IntentBox CLI (v0.1.0)

Usage:
  intentbox verify <policy.json> [--strict-warnings] [--json]
  intentbox diff <before.json> <after.json> [--fail-on-widen] [--json]
  intentbox hash <policy.json>
  intentbox schema
  intentbox version

Commands:
  verify   Validate JSON Schema + run static pre-flight contradiction solver
  diff     Compare two policy AST files and flag privilege widenings
  hash     Compute canonical 64-bit FNV-1a structural fingerprint
  schema   Print the formal Draft 2020-12 IntentBoxAST JSON Schema
  version  Print the IntentBox CLI version
`;

const VERSION = "0.1.0";

export interface CliIo {
  readFile(path: string): Promise<string>;
  stdout(text: string): void;
  stderr(text: string): void;
}

/**
 * Reads, parses, validates against the IntentBoxAST JSON schema, and converts a
 * policy file into an IntentBox. Any read/parse/validation failure is reported
 * via `io.stderr` and surfaced as a non-zero exit code rather than an uncaught
 * exception.
 */
async function loadValidatedAST(
  io: CliIo,
  file: string,
  command: string,
): Promise<IntentBoxAST | null> {
  let raw: string;
  try {
    raw = await io.readFile(file);
  } catch (err) {
    io.stderr(`Error reading "${file}" for \`intentbox ${command}\`: ${err instanceof Error ? err.message : String(err)}\n`);
    return null;
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    io.stderr(`Error parsing "${file}" as JSON for \`intentbox ${command}\`: ${err instanceof Error ? err.message : String(err)}\n`);
    return null;
  }
  const schemaCheck = validateASTSchema(parsed);
  if (!schemaCheck.valid) {
    io.stderr(`Schema validation failed for "${file}" in \`intentbox ${command}\`:\n`);
    for (const e of schemaCheck.errors) {
      io.stderr(`  [SCHEMA] ${e}\n`);
    }
    return null;
  }
  try {
    return fromAST(parsed);
  } catch (err) {
    io.stderr(`Error converting "${file}" to IntentBox for \`intentbox ${command}\`: ${err instanceof Error ? err.message : String(err)}\n`);
    return null;
  }
}

/**
 * Pure, testable CLI command runner accepting injected I/O so tests can invoke
 * every CLI command directly in-process as well as via `node dist/cli/index.js`.
 */
export async function runCli(args: readonly string[], io: CliIo): Promise<number> {
  const flags = new Set(args.filter((a) => a.startsWith("--")));
  const positional = args.filter((a) => !a.startsWith("--"));

  if (flags.has("--help") || flags.has("-h") || positional.length === 0) {
    io.stdout(USAGE);
    return 0;
  }

  if (flags.has("--version") || positional[0] === "version") {
    io.stdout(`v${VERSION}\n`);
    return 0;
  }

  const command = positional[0];

  if (command === "schema") {
    io.stdout(`${JSON.stringify(INTENTBOX_AST_JSON_SCHEMA, null, 2)}\n`);
    return 0;
  }

  if (command === "hash") {
    const file = positional[1];
    if (!file) {
      io.stderr("Error: `intentbox hash <policy.json>` requires a file path.\n");
      return 1;
    }
    const ast = await loadValidatedAST(io, file, "hash");
    if (ast === null) {
      return 1;
    }
    io.stdout(`${hashAST(ast)}\n`);
    return 0;
  }

  if (command === "verify") {
    const file = positional[1];
    if (!file) {
      io.stderr("Error: `intentbox verify <policy.json>` requires a file path.\n");
      return 1;
    }
    const jsonMode = flags.has("--json");
    const strictWarnings = flags.has("--strict-warnings");

    let parsed: unknown;
    try {
      parsed = JSON.parse(await io.readFile(file));
    } catch (err) {
      io.stderr(`Error reading/parsing "${file}": ${err instanceof Error ? err.message : String(err)}\n`);
      return 1;
    }

    const schemaCheck = validateASTSchema(parsed);
    if (!schemaCheck.valid) {
      if (jsonMode) {
        io.stdout(
          `${JSON.stringify({ valid: false, schemaErrors: schemaCheck.errors }, null, 2)}\n`,
        );
      } else {
        io.stderr(`Schema validation failed for "${file}":\n`);
        for (const e of schemaCheck.errors) {
          io.stderr(`  [SCHEMA] ${e}\n`);
        }
      }
      return 1;
    }

    const ast = fromAST(parsed);
    const report = verify(ast);
    const passed = report.valid && (!strictWarnings || report.warnings.length === 0);

    if (jsonMode) {
      io.stdout(`${JSON.stringify({ hash: hashAST(ast), ...report }, null, 2)}\n`);
      return passed ? 0 : 1;
    }

    io.stdout(
      `IntentBox "${ast.id}" (hash: ${hashAST(ast)}) — staticCoverage: ${report.stats.staticCoveragePercent}% (rule: ${Math.round(report.stats.ruleStaticCoverage * 100)}%)\n`,
    );
    for (const err of report.errors) {
      io.stderr(`  [ERROR ${err.code}] ${err.message}\n`);
    }
    for (const warn of report.warnings) {
      io.stdout(`  [WARN  ${warn.code}] ${warn.message}\n`);
    }
    if (passed) {
      io.stdout("Verification PASSED.\n");
      return 0;
    }
    io.stderr("Verification FAILED.\n");
    return 1;
  }

  if (command === "diff") {
    const beforeFile = positional[1];
    const afterFile = positional[2];
    if (!beforeFile || !afterFile) {
      io.stderr("Error: `intentbox diff <before.json> <after.json>` requires two file paths.\n");
      return 1;
    }
    const jsonMode = flags.has("--json");
    const failOnWiden = flags.has("--fail-on-widen");

    const beforeAst = await loadValidatedAST(io, beforeFile, "diff");
    if (beforeAst === null) {
      return 1;
    }
    const afterAst = await loadValidatedAST(io, afterFile, "diff");
    if (afterAst === null) {
      return 1;
    }
    const diff = diffBoxes(beforeAst, afterAst);

    if (jsonMode) {
      io.stdout(`${JSON.stringify(diff, null, 2)}\n`);
      return failOnWiden && diff.privilegeWidened ? 1 : 0;
    }

    io.stdout(`Diff: ${diff.hashBefore} -> ${diff.hashAfter} (${diff.identical ? "identical" : "modified"})\n`);
    if (diff.addedNegatives.length > 0) {
      io.stdout(`  + Added negatives:    ${diff.addedNegatives.join(", ")}\n`);
    }
    if (diff.removedNegatives.length > 0) {
      io.stdout(`  - Removed negatives:  ${diff.removedNegatives.join(", ")}\n`);
    }
    if (diff.modifiedNegatives.length > 0) {
      io.stdout(`  ~ Modified negatives: ${diff.modifiedNegatives.join(", ")}\n`);
    }
    if (diff.changedCaps.length > 0) {
      io.stdout(`  ~ Changed caps:       ${diff.changedCaps.join(", ")}\n`);
    }
    if (diff.allowlistChanged) {
      io.stdout("  ~ Allowlist changed\n");
    }

    if (diff.privilegeWidened) {
      io.stderr("  ! PRIVILEGE WIDENING DETECTED:\n");
      for (const reason of diff.wideningReasons) {
        io.stderr(`    - ${reason}\n`);
      }
      if (failOnWiden) {
        return 1;
      }
    }

    return 0;
  }

  io.stderr(`Unknown command "${command}". Run \`intentbox --help\` for usage.\n`);
  return 1;
}

async function mainIfInvokedAsCli(): Promise<void> {
  const proc = (globalThis as { process?: NodeProcessLike }).process;
  if (!proc || !Array.isArray(proc.argv)) {
    return;
  }
  const scriptArg = proc.argv[1] ?? "";
  if (!scriptArg.endsWith("cli/index.js") && !scriptArg.endsWith("cli/index.cjs") && !scriptArg.endsWith("/intentbox")) {
    return;
  }
  const fsMod = (await import("node:fs/promises" as string)) as NodeFsPromisesLike;
  const code = await runCli(proc.argv.slice(2), {
    readFile: (p) => fsMod.readFile(p, "utf8"),
    stdout: (s) => proc.stdout.write(s),
    stderr: (s) => proc.stderr.write(s),
  });
  proc.exitCode = code;
}

void mainIfInvokedAsCli();
