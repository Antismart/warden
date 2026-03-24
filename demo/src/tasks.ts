/**
 * @module tasks
 *
 * Tool definitions for Claude and sample demo task scenarios.
 * Each tool maps to a real Warden SDK operation; the schemas are
 * what Claude sees when deciding which function to call.
 */

import type Anthropic from "@anthropic-ai/sdk";

// ---------------------------------------------------------------------------
// Tool definitions
// ---------------------------------------------------------------------------

/** Tool definitions for Claude to call the Warden SDK. */
export const WARDEN_TOOLS: Anthropic.Tool[] = [
  {
    name: "transfer",
    description:
      "Transfer CKB from the delegated wallet to a recipient address. " +
      "The transfer is enforced by the on-chain lock script policy. " +
      "Returns a transaction hash on success or an error if the policy " +
      "rejects the transfer (e.g., over budget, not whitelisted).",
    input_schema: {
      type: "object" as const,
      properties: {
        recipient: {
          type: "string",
          description: "The CKB address of the recipient",
        },
        amount: {
          type: "number",
          description:
            "Amount of CKB to transfer (whole units, e.g. 10 for 10 CKB)",
        },
      },
      required: ["recipient", "amount"],
    },
  },
  {
    name: "check_budget",
    description:
      "Check the remaining spending budget for this agent. Returns daily " +
      "remaining, total remaining, daily spent, and total spent amounts in CKB.",
    input_schema: {
      type: "object" as const,
      properties: {},
    },
  },
  {
    name: "get_transaction_history",
    description:
      "Get recent transactions made by this agent from the delegated wallet. " +
      "Returns an array of objects with txHash, recipient, amount, and timestamp.",
    input_schema: {
      type: "object" as const,
      properties: {},
    },
  },
];

// ---------------------------------------------------------------------------
// Demo tasks
// ---------------------------------------------------------------------------

/** A named demo scenario with a natural-language instruction for Claude. */
export interface DemoTask {
  readonly name: string;
  readonly description: string;
}

/** Sample demo tasks that showcase autonomous agent spending. */
export const DEMO_TASKS: readonly DemoTask[] = [
  {
    name: "Scheduled Payments",
    description:
      "You are a payment agent managing a delegated CKB wallet with a 100 CKB " +
      "daily budget and 1,000 CKB total budget. Your task: " +
      "First, check your current budget. " +
      "Then pay Alice (ckt1qzda0cr08m85hc8jlnfp3zer7xulejywt49kt2rr0vthywaa50xwsqflz5rqw0m094ckp9rmdse2vz0hkgt4kcp4rfkmc) 20 CKB. " +
      "Then pay Bob (ckt1qzda0cr08m85hc8jlnfp3zer7xulejywt49kt2rr0vthywaa50xwsq0cferydh5nd5lwu5tm7vrxgmnru3elaqsz3sey4) 30 CKB. " +
      "Then try to pay Charlie (ckt1qzda0cr08m85hc8jlnfp3zer7xulejywt49kt2rr0vthywaa50xwsqdamkv2d5vl0v7qgehcaqhz0cpumfy5y5akys3ku) 60 CKB. " +
      "After each action, check your remaining budget and report on the result. " +
      "If a transfer fails due to budget limits, explain why and what the remaining budget is.",
  },
  {
    name: "Budget Management",
    description:
      "You are a treasury agent. Check your current budget, then make the " +
      "largest transfer possible to the community fund " +
      "(ckt1qzda0cr08m85hc8jlnfp3zer7xulejywt49kt2rr0vthywaa50xwsqflz5rqw0m094ckp9rmdse2vz0hkgt4kcp4rfkmc) " +
      "without exceeding your daily limit. Report the final state.",
  },
] as const;
