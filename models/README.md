# Models

The model checkpoints are distributed as **separate 7z archives**, not as
git-tracked binaries.  The 7z archives are provided separately (release or
artifact bundle); place them in this directory.

| Archive | Contents |
| --- | --- |
| [`reward_model_aggregate.7z`](https://github.com/Rutles4/ReMIX/releases/download/v1.0.0/reward_model_aggregate.7z) | `reward_model_aggregate/` (aggregate ADM-G) |
| [`reward_model_modsec.7z`](https://github.com/Rutles4/ReMIX/releases/download/v1.0.0/reward_model_modsec.7z) | `reward_model_modsec/` (target ADM-S) |
| [`ppo_s.7z`](https://github.com/Rutles4/ReMIX/releases/download/v1.0.0/ppo_s.7z) | `ppo_s.pth` (PPO-S policy) |
| [`ppo_aggregate.7z`](https://github.com/Rutles4/ReMIX/releases/download/v1.0.0/ppo_aggregate.7z) | `ppo_aggregate.pth` (aggregate PPO policy) |

## Extract

```bash
cd models
7z x reward_model_aggregate.7z
7z x reward_model_modsec.7z
7z x ppo_s.7z
7z x ppo_aggregate.7z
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
