export {
  IntentAbortError,
  IntentCheckpointError,
  IntentDeadlockError,
  OPAQUE_FN_SYMBOL,
  type AnyIntentBox,
  type AuditEvent,
  type BlockedWindow,
  type ConflictOriginKind,
  type DataFlowEnforcementMode,
  type DataFlowRuleInput,
  type EvalContext,
  type GateDecisionKind,
  type IntentBox,
  type IntentBoxAST,
  type IntentCaps,
  type IntentConflict,
  type IntentSessionOptions,
  type NarrowedIntentBox,
  type NegativeIntentKind,
  type NegativeIntentNode,
  type NegativeRuleInput,
  type OpaquePredicateFn,
  type PositiveIntentNode,
  type PositiveIntentOptions,
  type PredicateAST,
  type PreferenceNode,
  type Resolution,
  type ScalarValue,
  type SemanticCheckInput,
  type SemanticCheckVerdict,
  type SemanticEvaluator,
  type SequenceRuleOptions,
  type TaintOptions,
  type TripwireNode,
} from "../ast/types.js";

export {
  boxFromAST,
  createIntentBox,
  intentBox,
  intersectAllowlists,
  mergeCaps,
} from "../algebra/builder.js";

export { p, extractOpaquePredicates } from "../algebra/predicate.js";

export { compose } from "../algebra/compose.js";

export {
  evalPredicate,
  FORBIDDEN_PATH_SEGMENTS,
  matchesGlob,
  MAX_REGEX_INPUT_LENGTH,
  normalizeDotPath,
  resolveDotPath,
  validateDotPath,
} from "./evaluator.js";
export { hasNestedQuantifiers } from "./regex-safety.js";

export {
  createOllamaSemanticEvaluator,
  createOpenAICompatibleSemanticEvaluator,
  createCustomSemanticEvaluator,
} from "./semantic.js";

export {
  signEscalationSnapshot,
  verifyEscalationToken,
  type CreateCheckpointOptions,
  type EscalationGateSnapshot,
  type EscalationSnapshot,
  type EscalationToken,
} from "./checkpoint.js";

export {
  detectSecrets,
  shannonEntropy,
  TaintTracker,
  type SerializedTaintState,
} from "./taint.js";

export {
  stepSelectorMatchesCall,
  TrajectoryEngine,
  type PartialSequenceState,
  type SerializedTrajectoryState,
} from "./trajectory.js";

export {
  IntentGate,
  IntentSession,
  type GateEvaluationResult,
  type IntentGateSnapshot,
  type ProposedToolInvocation,
  type ResumeEscalationDecision,
  type ResumeSessionOptions,
} from "./gate.js";

export {
  formatDefaultRebound,
  wrapTools,
  type AnyTool,
  type EscalationDecision,
  type ExecutableToolObj,
  type RawToolFn,
  type ReboundPayload,
  type ToolMap,
  type WrappedToolset,
  type WrapToolsOptions,
} from "./adapter.js";
