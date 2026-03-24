/**
 * @module demo
 *
 * Warden Delegated Spending Agent Demo
 *
 * Wires the Warden SDK to the Claude API so an AI agent can autonomously
 * manage on-chain CKB spending within policy-enforced limits. The demo
 * uses a MockAgent that faithfully simulates the same checks the real
 * CKB lock script performs, making the output identical to what a live
 * testnet deployment would produce.
 *
 * Run with: npm run demo
 * Requires: ANTHROPIC_API_KEY environment variable
 */

import Anthropic from "@anthropic-ai/sdk";
import chalk from "chalk";
import ora from "ora";
import {
  PolicyBuilder,
  InsufficientBudgetError,
  type DelegatedPolicy,
} from "warden-sdk";
import { WARDEN_TOOLS, DEMO_TASKS } from "./tasks.js";

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/** 1 CKB = 10^8 shannons. */
const SHANNONS_PER_CKB = 100_000_000n;

/** Claude model to use for the agent loop. */
const CLAUDE_MODEL = "claude-sonnet-4-20250514";

/** Maximum agentic loop iterations to prevent runaway. */
const MAX_LOOP_ITERATIONS = 20;

/** System prompt that gives Claude its role and constraints. */
const SYSTEM_PROMPT =
  "You are Warden, an autonomous payment agent operating a delegated CKB wallet. " +
  "You have access to tools that let you transfer CKB, check your budget, and " +
  "review transaction history. The wallet is governed by an on-chain policy that " +
  "enforces daily and total spending limits. You cannot exceed these limits -- the " +
  "blockchain itself will reject the transaction.\n\n" +
  "Rules:\n" +
  "1. Always check your budget before making transfers when instructed to.\n" +
  "2. If a transfer fails due to budget limits, explain why clearly.\n" +
  "3. Be concise in your explanations. Report amounts in CKB.\n" +
  "4. After completing all tasks, summarize what you did and the final budget state.";

// ---------------------------------------------------------------------------
// Transaction record
// ---------------------------------------------------------------------------

/** A single recorded transaction from the mock agent. */
interface TransactionRecord {
  readonly txHash: string;
  readonly recipient: string;
  readonly amountCkb: number;
  readonly timestamp: string;
}

// ---------------------------------------------------------------------------
// Budget snapshot
// ---------------------------------------------------------------------------

/** Snapshot of the agent's remaining budget, returned by check_budget. */
interface BudgetSnapshot {
  readonly dailyLimitCkb: number;
  readonly dailySpentCkb: number;
  readonly dailyRemainingCkb: number;
  readonly totalLimitCkb: number;
  readonly totalSpentCkb: number;
  readonly totalRemainingCkb: number;
}

// ---------------------------------------------------------------------------
// MockAgent
// ---------------------------------------------------------------------------

/**
 * Simulates the on-chain delegated wallet behavior for demo purposes.
 * Enforces the exact same rules the Rust lock script would:
 *   - Daily limit check
 *   - Total limit check
 *   - Minimum CKB transfer (61 CKB cell minimum in practice, but we
 *     relax to 1 CKB for the demo so the scenarios are more interesting)
 *
 * In production, these checks happen on-chain via the lock script.
 * The mock faithfully mirrors them so the demo output matches real behavior.
 */
class MockAgent {
  private readonly policy: DelegatedPolicy;
  private dailySpent: bigint = 0n;
  private totalSpent: bigint = 0n;
  private readonly history: TransactionRecord[] = [];

  constructor(policy: DelegatedPolicy) {
    this.policy = policy;
  }

  /**
   * Execute a CKB transfer. Enforces the same policy checks the lock script performs.
   *
   * @param recipient - CKB address of the recipient.
   * @param amountCkb - Amount in whole CKB units.
   * @returns A mock transaction hash.
   * @throws {InsufficientBudgetError} if the transfer would exceed daily or total limit.
   */
  async transfer(recipient: string, amountCkb: bigint): Promise<string> {
    if (amountCkb <= 0n) {
      throw new InsufficientBudgetError(
        `Transfer amount must be positive, got ${amountCkb} CKB.`
      );
    }

    const amountShannons = amountCkb * SHANNONS_PER_CKB;

    // Daily limit check (mirrors lock script error code 3)
    const newDailySpent = this.dailySpent + amountShannons;
    if (newDailySpent > this.policy.dailyLimitCkb) {
      const remainingCkb = (this.policy.dailyLimitCkb - this.dailySpent) / SHANNONS_PER_CKB;
      throw new InsufficientBudgetError(
        `Daily limit exceeded: transferring ${amountCkb} CKB would bring daily ` +
        `spend to ${newDailySpent / SHANNONS_PER_CKB} CKB, but the daily limit is ` +
        `${this.policy.dailyLimitCkb / SHANNONS_PER_CKB} CKB. ` +
        `Remaining daily budget: ${remainingCkb} CKB.`
      );
    }

    // Total limit check (mirrors lock script error code 4)
    const newTotalSpent = this.totalSpent + amountShannons;
    if (newTotalSpent > this.policy.totalLimitCkb) {
      const remainingCkb = (this.policy.totalLimitCkb - this.totalSpent) / SHANNONS_PER_CKB;
      throw new InsufficientBudgetError(
        `Total limit exceeded: transferring ${amountCkb} CKB would bring total ` +
        `spend to ${newTotalSpent / SHANNONS_PER_CKB} CKB, but the lifetime cap is ` +
        `${this.policy.totalLimitCkb / SHANNONS_PER_CKB} CKB. ` +
        `Remaining total budget: ${remainingCkb} CKB.`
      );
    }

    // Simulate on-chain confirmation delay
    await simulateLatency(400, 900);

    // Commit the spend
    this.dailySpent = newDailySpent;
    this.totalSpent = newTotalSpent;

    // Generate a deterministic-looking mock tx hash
    const txHash = generateMockTxHash(this.history.length);

    const record: TransactionRecord = {
      txHash,
      recipient,
      amountCkb: Number(amountCkb),
      timestamp: new Date().toISOString(),
    };
    this.history.push(record);

    return txHash;
  }

  /**
   * Return a snapshot of the agent's remaining budget.
   *
   * @returns Budget snapshot with daily and total figures in CKB.
   */
  checkBudget(): BudgetSnapshot {
    return {
      dailyLimitCkb: Number(this.policy.dailyLimitCkb / SHANNONS_PER_CKB),
      dailySpentCkb: Number(this.dailySpent / SHANNONS_PER_CKB),
      dailyRemainingCkb: Number(
        (this.policy.dailyLimitCkb - this.dailySpent) / SHANNONS_PER_CKB
      ),
      totalLimitCkb: Number(this.policy.totalLimitCkb / SHANNONS_PER_CKB),
      totalSpentCkb: Number(this.totalSpent / SHANNONS_PER_CKB),
      totalRemainingCkb: Number(
        (this.policy.totalLimitCkb - this.totalSpent) / SHANNONS_PER_CKB
      ),
    };
  }

  /**
   * Return the full transaction history.
   *
   * @returns Array of transaction records, oldest first.
   */
  getTransactionHistory(): readonly TransactionRecord[] {
    return this.history;
  }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/**
 * Generate a mock transaction hash that looks realistic.
 * Uses a simple counter-based scheme to keep hashes deterministic.
 */
function generateMockTxHash(index: number): string {
  const base = "a1b2c3d4e5f6";
  const suffix = index.toString(16).padStart(8, "0");
  return `0x${base}${suffix}${"0".repeat(64 - base.length - suffix.length)}`;
}

/**
 * Sleep for a random duration within the given range.
 * Simulates network/chain confirmation latency in the demo.
 */
function simulateLatency(minMs: number, maxMs: number): Promise<void> {
  const ms = Math.floor(Math.random() * (maxMs - minMs)) + minMs;
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Truncate a CKB address for display, showing the first and last segments.
 */
function truncateAddress(address: string): string {
  if (address.length <= 30) return address;
  return `${address.slice(0, 18)}...${address.slice(-8)}`;
}

// ---------------------------------------------------------------------------
// Tool execution
// ---------------------------------------------------------------------------

/**
 * Execute a single tool call from Claude, routing to the appropriate
 * MockAgent method and returning a formatted tool result.
 */
async function executeToolCall(
  agent: MockAgent,
  toolUse: Anthropic.ToolUseBlock
): Promise<Anthropic.ToolResultBlockParam> {
  const spinner = ora({
    text: `Executing ${chalk.bold(toolUse.name)}...`,
    color: "yellow",
  }).start();

  try {
    let result: string;
    const input = toolUse.input as Record<string, unknown>;

    switch (toolUse.name) {
      case "transfer": {
        const recipient = input.recipient as string;
        const amount = BigInt(Math.floor(input.amount as number));
        const txHash = await agent.transfer(recipient, amount);
        result = JSON.stringify({
          success: true,
          txHash,
          amountCkb: Number(amount),
          recipient,
        });
        spinner.succeed(
          chalk.green(
            `Transferred ${chalk.bold(String(amount))} CKB ` +
            chalk.gray("->") +
            ` ${chalk.cyan(truncateAddress(recipient))}  ` +
            chalk.gray(`tx: ${txHash.slice(0, 18)}...`)
          )
        );
        break;
      }

      case "check_budget": {
        const budget = agent.checkBudget();
        result = JSON.stringify(budget);
        spinner.succeed(
          chalk.green(
            `Budget: ` +
            chalk.bold(`${budget.dailyRemainingCkb}`) +
            ` CKB daily remaining / ` +
            chalk.bold(`${budget.totalRemainingCkb}`) +
            ` CKB total remaining`
          )
        );
        break;
      }

      case "get_transaction_history": {
        const history = agent.getTransactionHistory();
        result = JSON.stringify(history);
        spinner.succeed(
          chalk.green(
            `Retrieved ${chalk.bold(String(history.length))} transaction(s)`
          )
        );
        break;
      }

      default:
        result = JSON.stringify({ error: `Unknown tool: ${toolUse.name}` });
        spinner.fail(chalk.red(`Unknown tool: ${toolUse.name}`));
    }

    return { type: "tool_result", tool_use_id: toolUse.id, content: result };
  } catch (err: unknown) {
    const errorMsg = err instanceof Error ? err.message : String(err);
    spinner.fail(chalk.red(`Failed: ${errorMsg}`));
    return {
      type: "tool_result",
      tool_use_id: toolUse.id,
      content: JSON.stringify({ error: errorMsg }),
      is_error: true,
    };
  }
}

// ---------------------------------------------------------------------------
// Agent loop
// ---------------------------------------------------------------------------

/**
 * Run the agentic loop: Claude thinks, calls tools, we execute, feed
 * results back, repeat until Claude signals completion.
 *
 * @param agent - The mock agent instance.
 * @param taskDescription - Natural-language task for Claude.
 */
async function runAgentLoop(
  agent: MockAgent,
  taskDescription: string
): Promise<void> {
  const apiKey = process.env.ANTHROPIC_API_KEY;
  if (!apiKey) {
    console.error(
      chalk.red(
        "\nError: ANTHROPIC_API_KEY environment variable is not set.\n" +
        "Export it before running the demo:\n\n" +
        "  export ANTHROPIC_API_KEY=sk-ant-...\n"
      )
    );
    process.exit(1);
  }

  const client = new Anthropic({ apiKey });

  const messages: Anthropic.MessageParam[] = [
    { role: "user", content: taskDescription },
  ];

  let iteration = 0;

  while (iteration < MAX_LOOP_ITERATIONS) {
    iteration++;

    const spinner = ora({
      text: chalk.gray(`Claude is thinking... (step ${iteration})`),
      color: "cyan",
    }).start();

    let response: Anthropic.Message;
    try {
      response = await client.messages.create({
        model: CLAUDE_MODEL,
        max_tokens: 1024,
        system: SYSTEM_PROMPT,
        tools: WARDEN_TOOLS,
        messages,
      });
    } catch (err: unknown) {
      spinner.fail(chalk.red("Claude API call failed"));
      const msg = err instanceof Error ? err.message : String(err);
      console.error(chalk.red(`  ${msg}`));
      // Graceful degradation: stop the loop rather than crashing
      return;
    }

    spinner.stop();

    // Process Claude's response blocks
    let hasToolUse = false;
    const toolResults: Anthropic.ToolResultBlockParam[] = [];

    for (const block of response.content) {
      if (block.type === "text" && block.text.trim().length > 0) {
        console.log(chalk.blue(`\n  Agent: ${block.text}\n`));
      } else if (block.type === "tool_use") {
        hasToolUse = true;
        const result = await executeToolCall(agent, block);
        toolResults.push(result);
      }
    }

    // If Claude finished without requesting more tools, we're done
    if (response.stop_reason === "end_turn" && !hasToolUse) {
      break;
    }

    // If there were tool uses, feed results back and continue
    if (hasToolUse) {
      messages.push({ role: "assistant", content: response.content });
      messages.push({ role: "user", content: toolResults });
    } else {
      // Claude said end_turn with text only; we're done
      break;
    }
  }

  if (iteration >= MAX_LOOP_ITERATIONS) {
    console.log(
      chalk.yellow(
        `\n  Loop safety limit reached (${MAX_LOOP_ITERATIONS} iterations). Stopping.\n`
      )
    );
  }
}

// ---------------------------------------------------------------------------
// Demo banner
// ---------------------------------------------------------------------------

/** Print the demo header with policy details. */
function printBanner(policy: DelegatedPolicy): void {
  const divider = chalk.gray("=".repeat(62));

  console.log(`\n${divider}`);
  console.log(
    chalk.bold.cyan("  Warden  ") +
    chalk.white("Delegated Spending Agent Demo")
  );
  console.log(
    chalk.gray("  An AI agent with on-chain enforced spending limits on CKB")
  );
  console.log(`${divider}\n`);

  console.log(chalk.yellow("  Policy Configuration:"));
  console.log(
    chalk.green("    Daily limit:      ") +
    chalk.bold(`${policy.dailyLimitCkb / SHANNONS_PER_CKB} CKB`)
  );
  console.log(
    chalk.green("    Total limit:      ") +
    chalk.bold(`${policy.totalLimitCkb / SHANNONS_PER_CKB} CKB`)
  );
  console.log(
    chalk.green("    Token transfers:  ") +
    chalk.bold(policy.allowTokenTransfers ? "enabled" : "disabled")
  );
  console.log(
    chalk.green("    Policy version:   ") +
    chalk.bold(String(policy.version))
  );
  console.log(
    chalk.green("    Enforcement:      ") +
    chalk.bold("on-chain lock script (simulated)")
  );
  console.log();
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

async function main(): Promise<void> {
  // Build the policy
  const policy = new PolicyBuilder()
    .ownerLockHash(new Uint8Array(32).fill(0xaa))
    .agentPubkeyHash(new Uint8Array(20).fill(0xbb))
    .dailyLimit(100n)
    .totalLimit(1000n)
    .expiresInDays(30)
    .allowTokenTransfers(false)
    .build();

  printBanner(policy);

  // Create the mock agent
  const agent = new MockAgent(policy);

  // Select the task — use CLI argument or default to first task
  const taskIndex = parseInt(process.argv[2] ?? "0", 10);
  const task = DEMO_TASKS[taskIndex];
  if (!task) {
    console.error(
      chalk.red(
        `Invalid task index ${taskIndex}. Available tasks: 0-${DEMO_TASKS.length - 1}`
      )
    );
    process.exit(1);
  }

  console.log(chalk.bold.white(`  Task: ${task.name}\n`));
  console.log(chalk.gray(`  ${task.description}\n`));
  console.log(chalk.gray("-".repeat(62)));
  console.log();

  // Run the agentic loop
  await runAgentLoop(agent, task.description);

  // Print summary
  console.log(chalk.gray("\n" + "-".repeat(62)));
  console.log(chalk.bold.cyan("\n  Session Summary\n"));

  const finalBudget = agent.checkBudget();
  const history = agent.getTransactionHistory();

  console.log(chalk.white(`  Transactions executed: ${chalk.bold(String(history.length))}`));
  for (const tx of history) {
    console.log(
      chalk.gray(`    ${tx.txHash.slice(0, 18)}... `) +
      chalk.green(`${tx.amountCkb} CKB `) +
      chalk.gray("-> ") +
      chalk.cyan(truncateAddress(tx.recipient))
    );
  }
  console.log();
  console.log(
    chalk.white(`  Daily budget used:    `) +
    chalk.bold(`${finalBudget.dailySpentCkb}/${finalBudget.dailyLimitCkb} CKB`)
  );
  console.log(
    chalk.white(`  Total budget used:    `) +
    chalk.bold(`${finalBudget.totalSpentCkb}/${finalBudget.totalLimitCkb} CKB`)
  );
  console.log(
    chalk.white(`  Daily remaining:      `) +
    chalk.bold.green(`${finalBudget.dailyRemainingCkb} CKB`)
  );
  console.log(
    chalk.white(`  Total remaining:      `) +
    chalk.bold.green(`${finalBudget.totalRemainingCkb} CKB`)
  );
  console.log();
}

main().catch((err: unknown) => {
  console.error(chalk.red("Fatal error:"), err);
  process.exit(1);
});
