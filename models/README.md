# Models

The model checkpoints are distributed as **separate zip archives**, not as
git-tracked binaries.  The archives are provided separately (release or
artifact bundle); place them in this directory.

| Archive | Contents |
| --- | --- |
| `reward_model_aggregate.zip` | `reward_model_aggregate/` (aggregate ADM-G) |
| `reward_model_modsec.zip` | `reward_model_modsec/` (target ADM-S) |
| `ppo_s.zip` | `ppo_s.pth` (PPO-S policy) |
| `ppo_aggregate.zip` | `ppo_aggregate.pth` (aggregate PPO policy) |

## Extract

```bash
cd models
unzip reward_model_aggregate.zip
unzip reward_model_modsec.zip
unzip ppo_s.zip
unzip ppo_aggregate.zip
```

After extraction, the default paths are:

```text
models/reward_model_aggregate/
models/reward_model_modsec/
models/ppo_s.pth
models/ppo_aggregate.pth
```

## State encoder (not in the model archives)

ReMIX uses `roberta-large` as the 1024-dimensional state encoder.  It is a
standard 1.4 GB backbone and is deliberately left outside the model archives:

```bash
bash models/download_roberta.sh
```

The default path is `models/roberta-large/`.  If you keep it elsewhere, pass
`--obs-model` to `train/train_ppo_modsec.py` or `--roberta-model` to
`examples/run_attack.py`.
