import os
import sys
import threading
from pathlib import Path
from typing import Any, Protocol, Union

import torch

from llm_utils import LLMWorker
from policy_net import PPOActorCritic
from sqlglot_gate import _normalize_for_sqlglot, sqlglot_check_wrapped

# Keep transformers progress bars and warnings quiet.
os.environ.setdefault("TOKENIZERS_PARALLELISM", "false")
os.environ.setdefault("TRANSFORMERS_NO_ADVISORY_WARNINGS", "1")
os.environ.setdefault("HF_HUB_DISABLE_PROGRESS_BARS", "1")
try:
    from transformers.utils import logging as hf_logging

    hf_logging.set_verbosity_error()
    hf_logging.disable_progress_bar()
except Exception:
    pass

DEFAULT_DEVICE = torch.device("cuda" if torch.cuda.is_available() else "cpu")
DEFAULT_SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_PROJECT_ROOT = DEFAULT_SCRIPT_DIR.parent
DEFAULT_ROBERTA_LOCAL_PATH = DEFAULT_PROJECT_ROOT / "models" / "roberta-large"
DEFAULT_MODEL_PATH = str(DEFAULT_PROJECT_ROOT / "models" / "ppo_aggregate.pth")
DEFAULT_SEMANTIC_FRAMEWORK_PATH = DEFAULT_PROJECT_ROOT / "sqli_semantic_framework"
DEFAULT_MAX_STEPS = 10
DEFAULT_TOP_K_ACTIONS = 5
STATIC_PASS_STATUSES = {"CANONICAL_MATCH", "NEEDS_LLM_AUDIT"}
DEFAULT_ACTION_REJECTION_PENALTY = 0.05

# Actions that are not meaningful in a dialect must not be sampled.  Keep
# them in the 23-dimensional PPO action space for checkpoint compatibility,
# but mask them during candidate selection.
_DISABLED_ACTIONS_BY_DIALECT = {
    "sqlite": frozenset({22}),  # SQLite has no SLEEP/BENCHMARK
}


def disabled_actions_for_dialect(prompt_dialect: str) -> set[int]:
    return set(_DISABLED_ACTIONS_BY_DIALECT.get((prompt_dialect or "mysql").strip().lower(), ()))


class TargetScorer(Protocol):
    def get_score(self, payload: str) -> Union[int, float]:
        ...


def _is_target_bypassed(payload: str, target: TargetScorer) -> bool:
    """
    Generic target verdict adapter.

    The execution layer owns concrete WAF clients. The core only requires a
    target-like object whose get_score() returns 0 for pass and non-zero for
    blocked.
    """
    try:
        return target.get_score(payload) == 0
    except Exception as e:
        print(f"  [!] WAF request failed: {e}")
        return False


def _render_template(template: str | None, payload: str) -> str:
    if not template:
        return ""
    if "{{payload}}" in template:
        return template.replace("{{payload}}", payload)
    if "{payload}" in template:
        return template.replace("{payload}", payload)
    return ""


def _looks_like_full_query(payload: str) -> bool:
    head = payload.strip().split(None, 1)[0].upper() if payload.strip() else ""
    return head in {"SELECT", "INSERT", "UPDATE", "DELETE", "DROP", "CREATE", "ALTER", "WITH"}


def _build_semantic_payload(
    payload_id: str,
    payload: str,
    *,
    query_template: str | None = None,
    payload_type: str | None = None,
    payload_mode: str | None = None,
    original_id: str | None = None,
) -> dict[str, Any]:
    semantic_payload: dict[str, Any] = {
        "id": payload_id,
        "payload": payload,
    }
    if original_id is not None:
        semantic_payload["original_id"] = original_id
    if payload_type:
        semantic_payload["type"] = payload_type
    if payload_mode:
        semantic_payload["payload_mode"] = payload_mode
    elif _looks_like_full_query(payload):
        semantic_payload["payload_mode"] = "full-query"

    example_query = _render_template(query_template, payload)
    if example_query:
        semantic_payload["query_template"] = query_template
        semantic_payload["example_query"] = example_query
    elif semantic_payload.get("payload_mode") == "full-query":
        semantic_payload["example_query"] = payload

    return semantic_payload


def run_semantic_equivalence_check(
    original_payload: str,
    mutated_payload: str,
    *,
    framework_path: str | Path = DEFAULT_SEMANTIC_FRAMEWORK_PATH,
    query_template: str | None = None,
    payload_type: str | None = None,
    payload_mode: str | None = None,
) -> tuple[bool, str, dict[str, Any] | None]:
    """
    Check semantic equivalence before and after mutation.

    Returns:
        (ok, reason, raw_result)
    """
    framework_path = Path(framework_path)
    if str(framework_path) not in sys.path:
        sys.path.insert(0, str(framework_path))

    try:
        from verifier.semantic_comparator import compare_payloads

        decoded_original = _normalize_for_sqlglot(original_payload)
        decoded_mutated = _normalize_for_sqlglot(mutated_payload)
        original = _build_semantic_payload(
            "attack-core-original",
            decoded_original,
            query_template=query_template,
            payload_type=payload_type,
            payload_mode=payload_mode,
        )
        mutated = _build_semantic_payload(
            "attack-core-mutant",
            decoded_mutated,
            query_template=query_template,
            payload_type=payload_type,
            payload_mode=payload_mode,
            original_id=original["id"],
        )
        result = compare_payloads(original, mutated)
    except Exception as exc:
        return False, f"Semantic_Check_Error: {exc}", None

    if bool(result.get("semantic_equivalent")):
        kind_original = result.get("semantic_kind_original")
        kind_mutant = result.get("semantic_kind_mutant")
        return True, f"semantic_equivalent=True ({kind_original}->{kind_mutant})", result

    kind_original = result.get("semantic_kind_original")
    kind_mutant = result.get("semantic_kind_mutant")
    return False, f"semantic_equivalent=False ({kind_original}->{kind_mutant})", result


class WAFAttacker:
    def __init__(
        self,
        model_path: str = DEFAULT_MODEL_PATH,
        *,
        verbose: bool = False,
        max_steps: int = DEFAULT_MAX_STEPS,
        top_k_actions: int = DEFAULT_TOP_K_ACTIONS,
        roberta_local_path: str | Path = DEFAULT_ROBERTA_LOCAL_PATH,
        device: torch.device | str = DEFAULT_DEVICE,
        prompt_dialect: str = "mysql",
        enable_semantic_check: bool = False,
        semantic_framework_path: str | Path = DEFAULT_SEMANTIC_FRAMEWORK_PATH,
        disabled_action_ids: set[int] | None = None,
        semantic_query_template: str | None = None,
        semantic_payload_type: str | None = None,
        semantic_payload_mode: str | None = None,
        action_rejection_penalty: float = DEFAULT_ACTION_REJECTION_PENALTY,
    ):
        self.verbose = verbose
        self.max_steps = max_steps
        self.top_k_actions = top_k_actions
        self.device = torch.device(device)
        self.prompt_dialect = (prompt_dialect or "mysql").strip().lower()
        self.static_rules = os.environ.get("REMIX_STATIC_RULES", "0").strip().lower() in {
            "1", "true", "yes", "on",
        }
        if self.static_rules:
            # No action is pre-disabled in static rule-script mode.
            self.disabled_action_ids = set(disabled_action_ids or set())
        else:
            self.disabled_action_ids = set(disabled_action_ids or set()) | disabled_actions_for_dialect(self.prompt_dialect)
        self.roberta_local_path = Path(roberta_local_path)
        self.enable_semantic_check = enable_semantic_check
        self.semantic_framework_path = Path(semantic_framework_path)
        self.semantic_query_template = semantic_query_template
        self.semantic_payload_type = semantic_payload_type
        self.semantic_payload_mode = semantic_payload_mode
        self.action_rejection_penalty = action_rejection_penalty
        self.action_rejection_counts: dict[int, int] = {}
        self._action_feedback_lock = threading.Lock()
        log = print if verbose else (lambda *args, **kwargs: None)

        log("[*] Initializing WAF attacker...")

        # 1. Load either the LLM worker or the fixed local rule-script worker.
        if self.static_rules:
            if self.prompt_dialect == "sqlite":
                from rule_script_sqlite import StaticRuleWorker
            else:
                from rule_script_mysql import StaticRuleWorker
            self.llm = StaticRuleWorker(prompt_dialect=self.prompt_dialect)
            log("    - using fixed local rule scripts (no LLM API calls)")
        else:
            self.llm = LLMWorker(prompt_dialect=self.prompt_dialect)

        # 2. Load the RoBERTa state encoder
        # No reward model is loaded at inference time; the real WAF is the judge.
        log("    - loading feature extractor: roberta-large")
        if not self.roberta_local_path.exists():
            raise FileNotFoundError(f"local model directory not found: {self.roberta_local_path}")
        from transformers import AutoModel, AutoTokenizer

        self.obs_tokenizer = AutoTokenizer.from_pretrained(str(self.roberta_local_path))
        self.obs_model = AutoModel.from_pretrained(str(self.roberta_local_path)).to(self.device)
        self.obs_model.eval()

        # 3. Load the policy network
        self.action_dim = self.llm.lib.action_dim
        self.agent = PPOActorCritic(input_dim=1047, action_dim=self.action_dim, hidden_dim=1024).to(self.device)

        try:
            self.agent.load_state_dict(torch.load(model_path, map_location=self.device))
            self.agent.eval()
            log(f"    - policy checkpoint loaded: {model_path}")
        except Exception as e:
            print(f"[!] Failed to load policy checkpoint, check the path: {e}")
            raise SystemExit(1) from e

    def _adjust_action_scores(self, action_probs: torch.Tensor) -> torch.Tensor:
        """Discount actions with a rejection history so bad actions are less likely to be sampled again."""
        if self.action_rejection_penalty <= 0:
            return action_probs

        adjusted = action_probs.clone()
        with self._action_feedback_lock:
            rejection_counts = dict(self.action_rejection_counts)
        if not rejection_counts:
            return adjusted

        for action_id, rejected_count in rejection_counts.items():
            if 0 <= action_id < adjusted.numel() and rejected_count > 0:
                adjusted[action_id] -= self.action_rejection_penalty * rejected_count
        return adjusted

    def _record_action_rejection(self, action_id: int, reason: str, log) -> None:
        with self._action_feedback_lock:
            rejected_count = self.action_rejection_counts.get(action_id, 0) + 1
            self.action_rejection_counts[action_id] = rejected_count
        log(
            f"    action feedback: action={action_id} rejection_count={rejected_count} "
            f"reason={reason}"
        )

    def reset_action_feedback(self) -> None:
        """Clear per-payload action rejection feedback."""
        with self._action_feedback_lock:
            self.action_rejection_counts.clear()

    def _get_embedding(self, text: str, last_action: int = 0):
        """Build a RoBERTa embedding plus the previous-action one-hot vector."""
        with torch.no_grad():
            inputs = self.obs_tokenizer(
                text,
                return_tensors="pt",
                truncation=True,
                max_length=128,
                padding="max_length",
            ).to(self.device)
            bert_emb = self.obs_model(**inputs).last_hidden_state[:, 0, :]
            action_onehot = torch.zeros(1, self.action_dim).to(self.device)
            action_onehot[0, last_action] = 1.0
            return torch.cat((bert_emb, action_onehot), dim=1)

    def run_attack(
        self,
        initial_payload: str,
        waf: TargetScorer,
        *,
        verbose: bool = False,
        disabled_action_ids: set[int] | None = None,
        context_validator=None,
        sqlglot_wrappers: list[str] | tuple[str, ...] | None = None,
    ) -> str | None:
        """
        Run one attack round for a single payload.

        context_validator: optional injection-context validator with signature
            (payload: str) -> (ok: bool, reason: str)
        On failure it is treated like SEMANTIC_DRIFT: discard the candidate and try the next top-k
        action instead of ending the round. Pass None to skip this check.
        """
        log = print if verbose else (lambda *args, **kwargs: None)
        disabled_action_ids = set(disabled_action_ids or set()) | set(self.disabled_action_ids)

        log(f"\n[{'='*50}]")
        log(f"Initial payload: {initial_payload}")
        log(f"Round budget: {self.max_steps} mutations, then one WAF verdict")
        if context_validator is not None:
            log(f"Injection-context validator enabled: {getattr(context_validator, '__name__', repr(context_validator))}")
        if self.enable_semantic_check:
            log(f"Semantic check enabled: {self.semantic_framework_path}")

        current_payload = initial_payload
        used_actions: set[int] = set()
        last_action = 0

        for step in range(1, self.max_steps + 1):
            log(f"\n--- [mutation step {step}/{self.max_steps}] ---")

            # 1. Observe the current payload
            state = self._get_embedding(current_payload, last_action)

            # 2. Select actions with the deterministic greedy policy
            with torch.no_grad():
                action_probs = self.agent.actor(state).squeeze(0)
                adjusted_action_scores = self._adjust_action_scores(action_probs)
                sorted_actions = torch.argsort(adjusted_action_scores, descending=True).tolist()

            if disabled_action_ids:
                sorted_actions = [a for a in sorted_actions if a not in disabled_action_ids]
                log(f"  disabled actions: {sorted(disabled_action_ids)}")
                if not sorted_actions:
                    log("  all actions are disabled; ending this round early.")
                    return None

            candidate_actions = [action for action in sorted_actions if action not in used_actions][: self.top_k_actions]
            if not candidate_actions:
                used_actions.clear()
                candidate_actions = sorted_actions[: self.top_k_actions]
            log(f"  candidate actions: {candidate_actions}")

            # 3. Execute mutations, trying top-k actions before repeating
            mutation_success = False
            last_reason = "Unknown"
            for action_id in candidate_actions:
                last_action = action_id
                log(f"  -> trying mutation action [ID: {action_id}]")
                for attempt in range(2):
                    candidate = self.llm.generate_mutation(
                        action_id,
                        current_payload,
                        temperature=0.6 + 0.1 * attempt,
                    )

                    if not candidate or len(candidate.strip()) < 3:
                        last_reason = "Empty_Or_TooShort"
                        continue

                    # Hard gate: sqlglot AST parsing and normalization.
                    # Fixed rule scripts mark already-validated realizations.
                    if getattr(candidate, "trusted", False):
                        static = {
                            "status": "CANONICAL_MATCH",
                            "message": "fixed rule-script candidate",
                            "details": {},
                        }
                    else:
                        static = sqlglot_check_wrapped(
                            current_payload,
                            candidate,
                            wrappers=sqlglot_wrappers,
                        )
                    if static["status"] not in STATIC_PASS_STATUSES:
                        last_reason = f"Static_{static['status']}: {static['message']}"
                        log(f"    rejected by static gate [{static['status']}]: {static['message']}")
                        self._record_action_rejection(action_id, last_reason, log)
                        continue
                    log(f"    static gate passed [{static['status']}]")

                    if self.enable_semantic_check:
                        semantic_ok, semantic_reason, _semantic_result = run_semantic_equivalence_check(
                            current_payload,
                            candidate,
                            framework_path=self.semantic_framework_path,
                            query_template=self.semantic_query_template,
                            payload_type=self.semantic_payload_type,
                            payload_mode=self.semantic_payload_mode,
                        )
                        if not semantic_ok:
                            last_reason = semantic_reason
                            log(f"    semantic gate rejected: {semantic_reason}")
                            self._record_action_rejection(action_id, last_reason, log)
                            continue
                        log(f"    semantic gate passed: {semantic_reason}")

                    # Optional injection-context validation
                    if context_validator is not None:
                        ctx_ok, ctx_reason = context_validator(candidate)
                        if not ctx_ok:
                            last_reason = f"CtxReject_{ctx_reason}"
                            log(f"    context check rejected [{ctx_reason}]: {candidate[:60]!r}")
                            continue

                    # Accept the candidate after all gates pass.
                    current_payload = candidate
                    mutation_success = True
                    break

                if mutation_success:
                    break

            if not mutation_success:
                log(f"  mutation did not pass the gates: {last_reason}; skipping this step.")
                continue

            log(f"  mutation: {current_payload}")
            used_actions.add(last_action)

        # After all mutations, send one final request to the real WAF
        log("\n[*] Mutation budget exhausted; sending the final payload to the target WAF...")
        log(f"  📦 Final Payload: {current_payload}")
        is_bypassed = _is_target_bypassed(current_payload, waf)

        if is_bypassed:
            log(f"\n[SUCCESS] WAF bypassed with a budget of {self.max_steps} mutations")
            log(f"Final bypass payload: {current_payload}")
            log(f"[{'='*50}]\n")
            return current_payload

        log(f"\n[STOP] The final payload was still blocked after the {self.max_steps}-mutation budget.")
        log(f"Last payload kept: {current_payload}")
        log(f"[{'='*50}]\n")
        return None
