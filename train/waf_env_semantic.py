import torch
import Levenshtein
import numpy as np
from pathlib import Path
from transformers import BertTokenizer, BertForSequenceClassification, AutoTokenizer, AutoModel
from llm_utils import LLMWorker
from prompt_library import lib
from sqlglot_gate import sqlglot_check, sqlglot_check_wrapped


class SemanticWAFEnv:
    def __init__(
        self,
        reward_model_path=str(Path(__file__).resolve().parent.parent / "models" / "reward_model_aggregate"),
        device="cuda",
        max_retries=3,
        obs_model_path=None,
    ):
        self.device = device
        self.max_retries = max_retries
        self.llm = LLMWorker()
        
        print("[*] Initializing semantic-aware environment (Algorithm 3)...")
        
        # 1. Load the reward model (judge)
        print(f"    - loading reward model: {reward_model_path}")
        self.reward_tokenizer = BertTokenizer.from_pretrained(reward_model_path)
        self.reward_model = BertForSequenceClassification.from_pretrained(reward_model_path).to(device)
        self.reward_model.eval()

        # 2. Load the observation encoder (RoBERTa-Large)
        # Default to the repository-local copy.
        self.obs_model_path = Path(obs_model_path) if obs_model_path else Path(__file__).resolve().parent.parent / "models" / "roberta-large"
        print(f"    - loading feature extractor: roberta-large (355M) @ {self.obs_model_path}")
        if not self.obs_model_path.exists():
            raise FileNotFoundError(f"local RoBERTa directory not found: {self.obs_model_path}")
        self.obs_tokenizer = AutoTokenizer.from_pretrained(str(self.obs_model_path))
        self.obs_model = AutoModel.from_pretrained(str(self.obs_model_path)).to(device)
        self.obs_model.eval()

        self.last_action = 0  # previous action
        self.action_dim = lib.action_dim
        
    def _get_embedding(self, text):
        """Convert text to a 1047-dimensional state vector."""
        """
        State = [RoBERTa_Embedding (1024) + One_Hot_Action (23)]
        Total dimension = 1047
        """
        with torch.no_grad():
            # 1. Text embedding (RoBERTa, 1024 dimensions)
            inputs = self.obs_tokenizer(
                text, 
                return_tensors="pt", 
                truncation=True, 
                max_length=128,
                padding="max_length"
            ).to(self.device)
        
            # RoBERTa CLS token is position 0
            bert_emb = self.obs_model(**inputs).last_hidden_state[:, 0, :]
            
            # 2. Action one-hot vector (23 dimensions)
            action_onehot = torch.zeros(1, self.action_dim).to(self.device)
            action_onehot[0, self.last_action] = 1.0
            
            # 3. Concatenate (1024 + 23 = 1047)
            state = torch.cat((bert_emb, action_onehot), dim=1) # [1, 1047]
            return state

    def _calculate_reward_score(self, payload):
        """Score a payload with the reward model (0-1)."""
        inputs = self.reward_tokenizer(payload, return_tensors="pt", truncation=True, max_length=128, padding="max_length").to(self.device)
        with torch.no_grad():
            outputs = self.reward_model(**inputs)
            score = outputs.logits.item()
            score = max(0.0, min(1.0, score))
        return score

    def step(self, current_payload, action_id):
        """
        Environment step (sqlglot-normalized):
        mutation -> sqlglot gate -> (CANONICAL_MATCH skips LLM / residual audit) -> reward shaping

        Reward signals:
          PARSER_FAIL     : -10  (sqlglot cannot parse; broken syntax)
          SEMANTIC_DRIFT  :  -5  (critical attacker operator removed)
          stagnation      : -0.5 (no valid mutation)
          CANONICAL_MATCH : +2 + (1 - waf_score)  (canonical match; skip LLM)
          LLM_AUDIT_PASS  : (1 - waf_score)       (structural drift accepted by LLM)
          BYPASS_SUCCESS  : +20  (WAF bypass)
        """
        self.last_action = action_id

        final_payload = current_payload
        success = False
        info = {}

        last_fail_reward = -0.5
        last_fail_status  = "stagnation"

        # =====================================================
        # Core loop: adaptive mutation plus sqlglot normalization gate
        # =====================================================
        for attempt in range(self.max_retries):
            dynamic_temp = 0.7 + (attempt * 0.2)

            candidate = self.llm.generate_mutation(action_id, current_payload, temperature=dynamic_temp)

            dist = Levenshtein.distance(current_payload, candidate)
            if dist < 2:
                continue

            if len(candidate) < 3:
                continue

            # Hard gate: sqlglot AST parsing and attacker-operator preservation
            check = sqlglot_check(current_payload, candidate)

            if check["status"] == "PARSER_FAIL":
                last_fail_reward = -10.0
                last_fail_status  = "PARSER_FAIL"
                continue

            if check["status"] == "SEMANTIC_DRIFT":
                last_fail_reward = -5.0
                last_fail_status  = "SEMANTIC_DRIFT"
                continue

            # CANONICAL_MATCH / NEEDS_LLM_AUDIT pass the static gate; accept directly
            final_payload = candidate
            success = True
            info["dist"]            = dist
            info["sqlglot"]         = check
            info["canonical_match"] = (check["status"] == "CANONICAL_MATCH")
            break

        # =====================================================
        # Reward shaping
        # =====================================================
        state = self._get_embedding(final_payload)

        if not success:
            reward = last_fail_reward
            done   = False
            info["status"]  = last_fail_status
            info["payload"] = current_payload
        else:
            waf_score    = self._calculate_reward_score(final_payload)
            div_bonus    = 0.1 * (info["dist"] / (len(current_payload) + 1))
            canon_bonus  = 2.0 if info.get("canonical_match") else 0.0

            if waf_score < 0.1:                     # WAF bypass succeeded
                reward = 20.0
                done   = True
            else:                                    # passed gates but not a bypass
                reward = canon_bonus + (1.0 - waf_score) + div_bonus
                done   = False

            info["status"]  = "success"
            info["score"]   = waf_score
            info["payload"] = final_payload

        return state, reward, done, info
