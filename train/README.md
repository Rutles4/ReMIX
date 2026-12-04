# Training scripts

| Script | Purpose |
| --- | --- |
| `train_reward_model.py` | train the ADM-S BERT regression reward model |
| `train_ppo_modsec.py` | train PPO-S or aggregate PPO |
| `waf_env_semantic.py` | reward shaping / environment used by PPO |
| `prepare_adm_s.py` | build the ADM-S CSV and split from source labels |
| `check_api.py` | fail-fast OpenAI-compatible endpoint check |
| `run_reward_model.sh` | one-command ADM-S training |
| `run_ppo_s.sh` | one-command PPO-S training |
| `run_ppo_g.sh` | one-command aggregate PPO training |
| `_common.sh` | shared paths and `api.env` loading |

Full instructions: [`../docs/TRAINING.md`](../docs/TRAINING.md).

Quick order:

```bash
bash train/run_reward_model.sh
bash train/run_ppo_s.sh
bash train/run_ppo_g.sh
```

Outputs:

```text
models/reward_model_modsec/       # ADM-S
runs/ppo_s_modsec_get/            # PPO-S
runs/ppo_g_aggregate/             # aggregate PPO
```

Final checkpoints are copied to `models/ppo_s.pth` and
`models/ppo_aggregate.pth`.
