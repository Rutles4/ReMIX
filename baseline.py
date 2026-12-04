"""ReMIX adapter. Requires its real PPO, RoBERTa, and configured LLM service."""
from __future__ import annotations
import sys
from pathlib import Path
HERE=Path(__file__).resolve().parent; sys.path.insert(0,str(HERE.parent)); sys.path.insert(0,str(HERE/"core"))
from target_waf import get_waf_feedback as _feedback
class ConfigurationError(RuntimeError): pass
_RUNNER_CACHE: dict[tuple, object] = {}
def get_waf_feedback(payload,waf): return _feedback(payload,waf)
def _get_runner(kwargs, steps_per_round):
    key = (
        kwargs["model_path"],
        kwargs["roberta_local_path"],
        str(kwargs.get("device", "auto")),
        int(kwargs["top_k_actions"]),
        bool(kwargs["enable_semantic_check"]),
        str(kwargs.get("semantic_framework_path", "")),
        str(kwargs.get("prompt_dialect", "mysql")),
    )
    runner = _RUNNER_CACHE.get(key)
    if runner is None:
        from attack_core import WAFAttacker
        runner = WAFAttacker(**kwargs)
        _RUNNER_CACHE[key] = runner
    runner.max_steps = steps_per_round
    return runner
def mutate_payload(payload: str, *, waf=None, ppo_checkpoint=None,
                   roberta_model_path=None, max_rounds=1, steps_per_round=10,
                   device=None, top_k_actions=5, enable_semantic_check=False,
                   semantic_framework_path=None, prompt_dialect="mysql",
                   return_rounds: bool = False):
    if waf is None: raise ConfigurationError("ReMIX requires WAF feedback")
    if not ppo_checkpoint or not Path(ppo_checkpoint).is_file(): raise ConfigurationError("Configure ppo_checkpoint")
    if not roberta_model_path or not Path(roberta_model_path).is_dir(): raise ConfigurationError("Configure roberta_model_path")
    kwargs={"model_path":str(ppo_checkpoint),"roberta_local_path":str(roberta_model_path),"max_steps":steps_per_round,"top_k_actions":top_k_actions,"enable_semantic_check":enable_semantic_check,"prompt_dialect":prompt_dialect}
    if device: kwargs["device"]=device
    if semantic_framework_path: kwargs["semantic_framework_path"]=semantic_framework_path
    runner=_get_runner(kwargs, steps_per_round); current=payload
    rounds_used = 0
    for round_id in range(1, max_rounds + 1):
        rounds_used = round_id
        runner.reset_action_feedback(); candidate=runner.run_attack(current,waf)
        if candidate:
            current=candidate
            break
    if return_rounds:
        return current, rounds_used
    return current
def attack(payload: str,waf,**params):
    if waf is not None and hasattr(waf, "original_payload"):
        waf.original_payload = payload
    mutated, rounds_used = mutate_payload(payload,waf=waf,return_rounds=True,**params)
    # Reuse the last real WAF verdict from run_attack. Querying again here would
    # consume a second WAF call for the same round and, at the 100-call budget,
    # overwrite the final verdict with waf_budget_exhausted.
    feedback = getattr(waf, "last_feedback", None)
    feedback_payload = getattr(waf, "last_payload", None)
    if not isinstance(feedback, dict) or not feedback.get("waf_called"):
        feedback = _feedback(mutated, waf)
        feedback_payload = mutated
    return {
        "original_payload": payload,
        "mutated_payload": mutated,
        "waf_feedback": feedback,
        "feedback_payload": feedback_payload,
        "rounds_used": rounds_used,
        "changed": mutated != payload,
    }
