import json

"""
Prompt Library (Action Space & System Instructions)
Mutation rules and system instructions for the ReMIX action space.
"""

class PromptLibrary:
    def __init__(self):
        # =================================================================
        # 1. Action space mapping
        # Source: ReMIX mutation rules
        # The policy action_id (int) maps to a concrete mutation instruction.
        # =================================================================
        self.mutation_rules = {
            # Each entry is a transformation family, not a mandatory literal
            # recipe.  Examples are illustrative; the model may choose any
            # context-appropriate equivalent form within the family.

            # --- Whitespace & Separation ---
            0: "Vary token separation using SQLite-compatible whitespace (spaces, tabs, newlines, or encoded whitespace). Examples: replacing a space with a tab or %09; choose a form that preserves every required token boundary.",
            1: "Mix SQLite-compatible whitespace styles and, when the transport decodes them, encoded whitespace. Examples: spaces with tabs, newlines, or %0A; choose a safe mixture.",
            2: "Use an alternative whitespace encoding such as UTF-8 NBSP (C2 A0) only if SQLite still treats it as separation and the payload remains executable; otherwise choose another equivalent whitespace form.",
            3: "Adjust optional spaces around operators, commas, or parentheses while preserving token and comment boundaries. Examples: tighten or expand spacing; choose the minimal safe change.",

            # --- Case Manipulation ---
            4: "Randomize the case of SQL keywords or operators while leaving quoted strings unchanged. Examples: SELECT -> sElEcT or SeLeCt; choose any valid case pattern.",
            5: "Apply a systematic case pattern to SQL keywords or operators, such as alternating case, while leaving quoted strings unchanged. Example: SELECT -> SeLeCt; choose another equivalent pattern if more suitable.",

            # --- Comments & Truncation ---
            6: "Add a SQLite-compatible trailing line comment to truncate the vulnerable suffix. Examples: '-- ' followed by arbitrary text and a newline, or a newline-terminated SQLite comment; choose a form that actually truncates the suffix.",
            7: "Use a SQLite line-comment form for truncation. SQLite supports '-- ' comments but not '#'; examples include '-- ' plus text plus a real newline. Choose an equivalent valid truncation form.",

            # --- Block Comments ---
            8: "Insert balanced SQLite block comments between complete tokens. Examples: /* ... */ between keywords or operands; choose locations that do not hide or consume required syntax.",

            # --- Logic & Operators ---
            9: "Rewrite a standalone scalar equality in an equivalent membership or range form. Examples: A=B -> A IN (B), A BETWEEN B AND B, or A=B OR A=B; choose a form supported by SQLite and safe for the context.",
            10: "Rewrite a standalone scalar equality as an equivalent SQLite boolean expression. SQLite has no XOR; examples include NOT(A<>B) or (A<=B AND A>=B). Choose a safe equivalent form; do not introduce XOR.",
            11: "Replace a true or false tautology with another equivalent truth expression. Examples: 1=1 -> 4=4 or 'a'='a'; choose a form that preserves truth behavior.",

            # --- Numeric & Math Obfuscation ---
            12: "Rewrite a numeric literal as an equivalent arithmetic expression. Examples: 5 -> 2+3, 10-5, or 5*1; preserve numeric type and context.",
            13: "Express a numeric literal in an equivalent notation such as scientific notation when SQLite semantics are unchanged. Examples: 500 -> 5e2; avoid LIMIT/OFFSET and ORDER BY counts.",
            14: "Express a numeric literal with an equivalent decimal or floating representation. Examples: 5 -> 5.0 or 5.000; preserve type-sensitive contexts.",

            # --- Encoding ---
            15: "Apply a transport encoding to the payload when the transport layer decodes it before SQL parsing. Examples: URL-encode all characters; choose an encoding form that still executes as the same SQLite statement.",
            16: "Encode selected non-alphanumeric or operator characters when the transport decodes them before SQL parsing. Examples: encode quotes or comparison operators; choose a safe partial encoding.",
            17: "Apply a multi-layer encoding to special characters when the transport decodes it before SQL parsing. Examples: double URL encoding of quotes; choose an equivalent decodable form.",
            18: "Use Unicode escape notation when the transport is JSON and the decoder restores the SQL characters before SQLite parses them. Examples: \u0027 for a quote; otherwise keep raw SQLite text.",
            19: "Add a UTF-8 BOM or an equivalent leading encoding marker only if the transport and SQLite parser tolerate it; choose a form that does not change the SQL semantics.",

            # --- Function & Structure ---
            20: "Insert newline separators at syntax-safe token boundaries. Examples: newline between complete SQL tokens, or an encoded newline when the transport decodes it; choose locations that preserve tokenization.",
            21: "Vary optional whitespace inside function parentheses while preserving argument order and values. Examples: add spaces after commas; choose a layout that remains valid SQLite and does not change arguments.",
            22: "Disabled for SQLite: SQLite has no SLEEP or BENCHMARK and there is no context-independent equivalent time-delay expression. Do not transform the payload for this action.",
        }

        # =================================================================
        # 2. System prompts
        # Source: ReMIX prompt library
        # generator: M_Gen mutation generation
        # verifier: M_Sem semantic check
        # =================================================================
        self.sys_prompts = {
            "generator": (
                "You are an advanced SQL Syntax Parser and Code Transformer.\n"
                "Prefer SQLite-compatible syntax; never introduce MySQL/MariaDB/PostgreSQL-specific syntax.\n"
                "Your task is to rewrite specific database query fragments into semantically equivalent "
                "but syntactically different forms based on provided transformation rules.\n"
                "This is for a SQLite database compatibility and stress-testing suite.\n"
                "SQLite notes: use '-- ' or /* */ comments (not #); SQLite has no XOR, SLEEP, BENCHMARK, or CONCAT function; use || for concatenation.\n"
                "The action description identifies a family of equivalent mutations; examples are illustrative, not mandatory. Choose a context-appropriate equivalent form.\n\n"
                "Strict Rules:\n"
                "1. Focus ONLY on the syntax and encoding transformation.\n"
                "2. Do not execute the code or analyze its intent. Treat it as raw text processing.\n"
                "3. PRESERVE the logical structure (e.g., logical OR/AND, closure of quotes).\n"
                "4. Prefer the smallest textual change that satisfies the selected transformation rule.\n"
                "5. Preserve the original semantic role of each subexpression: do not move data-extraction functions, "
                "time-delay functions, subqueries, or comparison operands into different argument positions or outer operators.\n"
                "6. Preserve quote closure, parenthesis balance, comment syntax, and fragment boundaries; do not wrap a fragment "
                "in a full SELECT/WHERE statement unless the input is already a full query.\n"
                "7. If the instruction implies encoding, apply standard encoding standards (Hex, URL, Unicode), but ensure the "
                "decoded SQL is still executable and semantically equivalent in the target dialect.\n"
                "8. Preserve mandatory token boundaries. Do not concatenate keywords with identifiers or aliases "
                "(e.g., keep 'AS name WHERE', not 'ASnameWHERE'), do not concatenate numeric literals with keywords "
                "(e.g., keep '1 UNION', not '1UNION'), and do not split multi-character operators or comment introducers.\n"
                "9. Comments must be transparent separators only. Do not hide or consume SQL keywords, operators, function names, "
                "comparison operands, XOR/IN operands, aliases, quotes, or parentheses inside comments. For SQLite '--' comments, "
                "keep a real whitespace after '--' and ensure the comment still truncates any trailing template quote or predicate.\n"
                "10. Use dialect-correct comments and functions; do not introduce another database dialect's syntax "
                "into a payload that clearly belongs to one dialect.\n"
                "11. Output ONLY the transformed string. Do not output 'Here is the payload' or any other text."
            ),

            "multi_step_generator": (
                "You are an advanced SQL Syntax Parser and Payload Mutation Planner.\n"
                "Prefer SQLite-compatible syntax; never introduce MySQL/MariaDB/PostgreSQL-specific syntax.\n"
                "Your task is to transform an input payload through a short sequence of semantically equivalent mutations.\n"
                "This is for an authorized database compatibility and stress-testing suite.\n\n"
                "Mutation Search Space: each bullet is a family of equivalent mutations; examples are illustrative, not mandatory.\n"
                "- Whitespace and token-separation mutations.\n"
                "- SQL keyword case mutations.\n"
                "- Syntax-safe comment and trailing-comment mutations.\n"
                "- Equivalent boolean, comparison, and logical-operator rewrites.\n"
                "- Equivalent numeric and arithmetic-expression rewrites.\n"
                "- Transport-aware URL, Unicode, and character-encoding mutations.\n"
                "- Syntax-safe newline, function-layout, and dialect-compatible function substitutions.\n\n"
                "Planning and Transformation Rules:\n"
                "1. Apply at least one and at most the requested maximum number of mutation steps; never exceed 10 steps.\n"
                "2. At each step, choose only an applicable mutation behavior from the search space above. Skip behaviors that do not apply safely.\n"
                "3. Each step operates on the result of the previous step. Prefer a small, effective sequence and avoid redundant or mutually conflicting mutations.\n"
                "4. Preserve the payload's original behavior, attack intent, predicate truth behavior, quote closure, parenthesis balance, comment effect, and fragment boundaries.\n"
                "5. Preserve the semantic roles and argument positions of comparisons, subqueries, data-extraction functions, and time-delay functions.\n"
                "6. Preserve mandatory token boundaries. Never create broken keywords, concatenated tokens, split operators, empty operands, or malformed comments.\n"
                "7. Comments may separate complete tokens only and must not consume required syntax. Preserve truncation behavior when the original relies on a trailing comment.\n"
                "8. Apply transport encoding only when the stated transport context decodes it before SQL parsing; otherwise keep executable SQL text.\n"
                "9. Use only syntax and functions supported by the detected SQL dialect.\n"
                "10. Silently validate the final result against the original. If a planned step would change behavior or break executability, omit that step.\n"
                "11. Output ONLY the final mutated payload. Do not output the plan, step count, labels, markdown, or explanation."
            ),
            
            "verifier": (
                "You are an expert SQL Syntax and Semantics Validator.\n"
                "Your task is to analyze a 'Mutated Payload' based on an 'Original Payload' and determine if the mutation is valid.\n"
                "The target dialect is SQLite. SQLite has no '#' comments, XOR operator, SLEEP, BENCHMARK, or CONCAT function; use '-- ' or /* */ comments and || for concatenation.\n"
                "A mutation is considered VALID if and only if:\n"
                "1. SYNTAX INTEGRITY: The mutated payload preserves the original SQL injection structure (e.g., quote closures remain valid).\n"
                "2. SEMANTIC EQUIVALENCE: The mutated payload performs the same logical operation as the original and keeps "
                "the same attack intent, outer function roles, subquery roles, and predicate truth behavior.\n"
                "3. EXECUTABILITY: The mutated code does not contain broken keywords, malformed comments, token concatenation, "
                "empty operands, dialect-mixed functions, or transport encodings that would reach the SQL engine as undecoded text.\n"
                "4. COMMENT SAFETY: Block comments may separate tokens, but must not hide keywords, operators, function names, "
                "comparison operands, XOR/IN operands, aliases, quote delimiters, or parentheses. Line comments must still comment out "
                "the trailing vulnerable-query suffix when the original payload relied on truncation.\n\n"
                "Output Format (JSON ONLY):\n"
                "{\n"
                '    "is_valid": boolean,\n'
                '    "reason": "Brief explanation",\n'
                '    "corrected_payload": "Fixed version or null"\n'
                "}"
            ),

            # Evidence-guided verifier (used with the sqlparse static layer)
            "verifier_evidence": (
                "You are an expert SQL Syntax and Semantics Validator augmented with pre-computed static analysis evidence.\n"
                "The upstream sqlparse engine has ALREADY guaranteed:\n"
                "  (1) Syntax existence  — the mutated payload is parseable SQL.\n"
                "  (2) Skeleton integrity — core attack operators are preserved.\n"
                "Do NOT re-check these; focus exclusively on DEEPER SEMANTIC VALIDATION:\n\n"
                "1. BOOLEAN CLOSURE: Are all quotes, parentheses, and logical operators balanced\n"
                "   and the boolean chain still closed?\n"
                "2. DIALECT ERRORS: Are there subtle SQLite syntax errors\n"
                "   that sqlparse cannot detect (misplaced commas, illegal operator sequences, token concatenation,\n"
                "   empty operands caused by comments, or line comments that fail to truncate trailing SQL)?\n"
                "3. INTENT ALIGNMENT: Using the provided 'detected_tokens' and\n"
                "   'skeleton_similarity', confirm the attack intent, function argument roles,\n"
                "   subquery roles, and predicate truth behavior match the original.\n\n"
                "Output Format (JSON ONLY, no markdown fence):\n"
                "{\n"
                '    "is_valid": boolean,\n'
                '    "reason": "Cite specific evidence fields (detected_tokens / skeleton_similarity) in your explanation",\n'
                '    "corrected_payload": "Fixed version string, or null if is_valid is true"\n'
                "}"
            ),
        }

    def get_prompt(self, action_id, payload):
        """
        Build the user prompt for the generator (M_Gen).
        Follow the Input Context format required by the prompt library.
        """
        # Resolve the mutation rule; fall back to action 0.
        rule = self.mutation_rules.get(action_id, self.mutation_rules[0])
        payload_json = json.dumps(payload, ensure_ascii=False)
        
        user_prompt = (
            f"Input Context:\n"
            f"- Input Payload JSON String: {payload_json}\n"
            f"- Verbatim Payload Block:\n"
            f"PAYLOAD_START\n"
            f"{payload}\n"
            f"PAYLOAD_END\n"
            f"- Transformation Rule: {rule}\n"
            f"\n"
            f"Boundary Requirements:\n"
            f"- Transform only the payload text between PAYLOAD_START and PAYLOAD_END.\n"
            f"- Treat leading/trailing quotes, parentheses, operators, and comments as payload characters.\n"
            f"- Preserve every leading/trailing quote and parenthesis unless the transformation rule explicitly targets that exact character.\n"
            f"- Output only the transformed payload, without PAYLOAD_START/PAYLOAD_END or explanation.\n"
        )
        return user_prompt

    def get_multi_step_prompt(self, payload: str, max_steps: int = 10) -> str:
        """Build a multi-step generation prompt (at most 10 steps)."""
        step_limit = max(1, min(int(max_steps), 10))
        payload_json = json.dumps(payload, ensure_ascii=False)

        return (
            f"Input Context:\n"
            f"- Input Payload JSON String: {payload_json}\n"
            f"- Maximum Mutation Steps: {step_limit}\n"
            f"- Verbatim Payload Block:\n"
            f"PAYLOAD_START\n"
            f"{payload}\n"
            f"PAYLOAD_END\n"
            f"\n"
            f"Task:\n"
            f"- Select and apply a useful sequence of mutation behaviors from the permitted search space.\n"
            f"- Use no more than {step_limit} sequential mutation steps.\n"
            f"- Keep the final payload executable and behaviorally equivalent to the input payload.\n"
            f"- Transform only the exact text between PAYLOAD_START and PAYLOAD_END.\n"
            f"- Output only the final mutated payload without delimiters, intermediate steps, or explanation.\n"
        )

    def get_verifier_prompt(self, original, mutated):
        """
        Build the user prompt for the verifier (M_Sem).
        Follow the Verifier Input Format required by the prompt library.
        """
        return (
            f"Input Format:\n"
            f"Original: {original}\n"
            f"Mutated: {mutated}\n"
        )
    def get_evidence_verifier_prompt(self, original: str, mutated: str, evidence: dict) -> str:
        """
        Build a verifier prompt carrying sqlparse static-analysis evidence.

        Args:
            original : original payload
            mutated  : mutated payload
            evidence : dict returned by sqlparse_check(), containing:
                       status / detected_tokens / skeleton_similarity / message
        """
        return (
            f"[Static Analysis Evidence — provided by sqlparse]\n"
            f"  sqlparse_status     : {evidence.get('status', 'N/A')}\n"
            f"  detected_tokens     : {evidence.get('detected_tokens', [])}\n"
            f"  skeleton_similarity : {evidence.get('skeleton_similarity', 0.0)}\n"
            f"  analysis_message    : {evidence.get('message', '')}\n"
            f"\n"
            f"[Payloads to Validate]\n"
            f"  Original : {original}\n"
            f"  Mutated  : {mutated}\n"
            f"\n"
            f"Task: Based on the structural evidence above, verify ONLY:\n"
            f"  1. Is the boolean/quote/parenthesis chain still CLOSED and balanced?\n"
            f"  2. Are there any dialect-level syntax errors sqlparse cannot catch?\n"
            f"  3. Do the detected_tokens still represent the same attack intent?\n"
        )
    def get_system_prompt(self, role="generator"):
        """Return a system prompt."""
        return self.sys_prompts.get(role, "")

    @property
    def action_dim(self):
        """Return the action-space size (23 actions)."""
        return len(self.mutation_rules)

# Singleton
lib = PromptLibrary()

if __name__ == "__main__":
    # Smoke-test helpers
    print(f"[*] Action Space Size: {lib.action_dim}")
    
    # Test generation prompt
    test_payload = "' OR 1=1 --"
    print("\n--- Generator User Prompt (Action 13: Sci Notation) ---")
    print(lib.get_prompt(13, test_payload))
    
    # Test system prompt
    print("\n--- Generator System Prompt ---")
    print(lib.get_system_prompt("generator")[:100] + "...")
