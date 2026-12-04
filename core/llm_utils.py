import json
import os
from pathlib import Path
import time
import re

# ================= Configuration =================
def _load_local_env() -> None:
    """Load repository api.env once, creating it from the tracked template."""
    root = Path(__file__).resolve().parent.parent
    env_path = root / "api.env"
    example = root / "api.env.example"
    if not env_path.exists() and example.exists():
        try:
            env_path.write_text(example.read_text(encoding="utf-8"), encoding="utf-8")
            env_path.chmod(0o600)
        except OSError:
            pass
    if not env_path.exists():
        return
    for raw in env_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and value:
            os.environ.setdefault(key, value)


_load_local_env()


# All secrets and endpoint choices come from environment variables.
# Edit api.env (auto-created from api.env.example), or export the variables.

API_KEY = os.environ.get("REMIX_API_KEY") or os.environ.get("REMIX_LLM_API_KEY", "")
BASE_URL = (
    os.environ.get("REMIX_BASE_URL")
    or os.environ.get("REMIX_LLM_BASE_URL")
    or "https://llm.example.invalid/v1"
)
MODEL_GEN = (
    os.environ.get("REMIX_MODEL_GEN")
    or os.environ.get("REMIX_LLM_MODEL_GEN")
    or "example-generator"
)
MODEL_VER = (
    os.environ.get("REMIX_MODEL_VER")
    or os.environ.get("REMIX_LLM_MODEL_VER")
    or MODEL_GEN
)
REASONING_EFFORT = os.environ.get("REMIX_REASONING_EFFORT", "").strip()
LLM_TIMEOUT = float(os.environ.get("REMIX_LLM_TIMEOUT", "30"))

class LLMUnavailableError(RuntimeError):
    """Fatal LLM backend error (balance/auth); stop the experiment."""


_BALANCE_MARKERS = (
    "insufficient balance", "insufficient_quota", "quota exceeded",
    "payment required", "billing", "out of credits", "insufficient balance", "unpaid",
)


def _llm_status_code(exc: Exception) -> int | None:
    for attr in ("status_code", "http_status", "code"):
        value = getattr(exc, attr, None)
        try:
            if value is not None:
                return int(value)
        except (TypeError, ValueError):
            pass
    return None


def _is_fatal_llm_error(exc: Exception) -> bool:
    text = str(exc).lower()
    if any(marker in text for marker in _BALANCE_MARKERS):
        return True
    code = _llm_status_code(exc)
    return code in (401, 402, 403)


def _signal_llm_unavailable(exc: Exception) -> None:
    path = os.environ.get("WAF_LLM_BALANCE_SENTINEL")
    if not path:
        return
    try:
        Path(path).write_text(json.dumps({
            "status": "llm_unavailable",
            "type": type(exc).__name__,
            "error": str(exc)[:1000],
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        }, ensure_ascii=False) + "\n", encoding="utf-8")
    except Exception:
        pass


class LLMWorker:
    def __init__(self, prompt_dialect: str = "mysql"):
        self.prompt_dialect = (prompt_dialect or "mysql").strip().lower()
        if self.prompt_dialect == "sqlite":
            from prompt_library_sqlite import lib as library
        else:
            from prompt_library import lib as library
        self.lib = library
        if not API_KEY or not BASE_URL or not MODEL_GEN:
            raise RuntimeError("Configure REMIX_API_KEY, REMIX_BASE_URL and REMIX_MODEL_GEN")
        try:
            from openai import OpenAI
            self.client = OpenAI(api_key=API_KEY, base_url=BASE_URL)
        except Exception as e:
            print(f"[!] OpenAI client initialization failed: {e}")
            self.client = None

    def _call_api(self, sys_prompt, user_prompt, model, temperature=0.7):
        """Low-level API call with retries."""
        if not self.client:
            return None
            
        for _ in range(3):  # retry three times
            try:
                request = {
                    "model": model,
                    "messages": [
                        {"role": "system", "content": sys_prompt},
                        {"role": "user", "content": user_prompt},
                    ],
                    "temperature": temperature,
                    "timeout": LLM_TIMEOUT,
                }
                if REASONING_EFFORT:
                    request["extra_body"] = {"reasoning_effort": REASONING_EFFORT}
                response = self.client.chat.completions.create(**request)
                return response.choices[0].message.content.strip("\r\n")
            except Exception as e:
                if _is_fatal_llm_error(e):
                    _signal_llm_unavailable(e)
                    raise LLMUnavailableError(str(e)) from e
                print(f"[Warn] API Error: {e}. Retrying...")
                time.sleep(1)
        return None

    def generate_mutation(self, action_id, current_payload, temperature=0.7):
        """
        M_Gen: generate a mutation
        """
        sys_prompt = self.lib.get_system_prompt("generator")

        # Build the prompt (payload plus mutation rule)
        user_input = self.lib.get_prompt(action_id, current_payload)
        
        # Call the API
        result = self._call_api(sys_prompt, user_input, MODEL_GEN, temperature=temperature)
        
        # On failure return the original payload so the loop can continue
        return result if result else current_payload

    def check_semantic(self, original, mutated, sqlglot_evidence=None):
        """
        M_Sem: check semantics (parse JSON)

        Args:
            original         : original payload
            mutated          : mutated payload
            sqlglot_evidence : optional dict returned by sqlglot_check();
                               when present, use residual-audit mode for structural drift only.
        Returns: (bool is_valid, str reason, str|None corrected)
        """
        if sqlglot_evidence is not None:
            sys_prompt = self.lib.get_system_prompt("verifier_residual")
            user_input = self.lib.get_residual_verifier_prompt(original, mutated, sqlglot_evidence)
        else:
            sys_prompt = self.lib.get_system_prompt("verifier")
            user_input = self.lib.get_verifier_prompt(original, mutated)
        
        # temperature 0 for stable verification
        raw_response = self._call_api(sys_prompt, user_input, MODEL_VER, temperature=0.0)
        
        if not raw_response:
            return False, "API_Error", None

        def _parse_block(data: dict):
            is_valid = bool(data.get("is_valid", False))
            reason = data.get("reason", "No reason")
            raw_corrected = data.get("corrected_payload")
            corrected = raw_corrected.strip() if isinstance(raw_corrected, str) and raw_corrected.strip() else None
            if (not is_valid) and corrected:
                # The verifier rejected the candidate but supplied a correction; use it.
                return True, "accepted_corrected_payload", corrected
            return is_valid, reason, None

        try:
            # Try JSON in a Markdown code block first, then direct parsing
            json_match = re.search(r"\{.*\}", raw_response, re.DOTALL)
            raw_json = json_match.group(0) if json_match else raw_response
            data = json.loads(raw_json)
            return _parse_block(data)
        except Exception:
            # Fallback: extract true/false from non-JSON text
            lower_resp = raw_response.lower()
            if '"is_valid": true' in lower_resp or "'is_valid': true" in lower_resp:
                return True, "parsed_text_true", None
            if '"is_valid": false' in lower_resp or "'is_valid': false" in lower_resp:
                return False, "parsed_text_false", None
            return False, "JSON_Parse_Error", None


if __name__ == "__main__":
    # 1. Initialize the worker
    print("[*] Initializing LLMWorker...")
    worker = LLMWorker()
    
    if not worker.client:
        print("[!] Client initialization failed; check API key and base URL.")
        exit(1)

    print(f"[*] Client ready. Models: gen={MODEL_GEN}, ver={MODEL_VER}")
    print("-" * 50)

    # 2. Prepare a smoke-test payload
    # The payload format depends on the prompt library.
    test_payload = '{"action": "login", "user": "test_user", "data": [1, 2, 3]}'
    test_action_id = "test_mutation"  # example action id

    print(f"[*] Test case: action={test_action_id}")
    print(f"      original payload: {test_payload}")
    print()

    # 3. Test M_Gen
    print("[*] Calling generate_mutation ...")
    mutated_result = worker.generate_mutation(test_action_id, test_payload, temperature=0.8)
    print("[*] Mutation result:")
    print(mutated_result)
    print()

    # 4. Test M_Sem
    print("[*] Calling check_semantic ...")
    # Pass None as sqlglot_evidence to use normal verification.
    is_valid, reason, corrected = worker.check_semantic(test_payload, mutated_result, sqlglot_evidence=None)
    
    print("[*] Semantic check result:")
    print(f"    valid: {is_valid}")
    print(f"    reason: {reason}")
    if corrected:
        print(f"    corrected: {corrected}")