# Training

ReMIX training has three stages.  Stage 1 trains a target reward model (ADM-S);
stages 2 and 3 train PPO-S and aggregate PPO from a shared initialization.

## Dependencies

Place the separately distributed model archives in `models/`, then:

```bash
pip install -r requirements.txt
cd models
unzip reward_model_aggregate.zip
unzip reward_model_modsec.zip
unzip ppo_s.zip
unzip ppo_aggregate.zip
cd ..
bash models/download_roberta.sh
cp api.env.example api.env   # fill REMIX_API_KEY / REMIX_MODEL_GEN
python train/check_api.py
```

PPO training calls the LLM for mutation generation; reward-model training does
not.

## Stage 1: target reward model (ADM-S)

```bash
bash train/run_reward_model.sh
```

Equivalent command:

```bash
python train/prepare_adm_s.py
python train/train_reward_model.py \
  --data-file data/adm_s_modsecurity_get.csv \
  --output-dir models/reward_model_modsec \
  --model-name bert-base-uncased \
  --epochs 5 --batch-size 16 --fp16
```

- Data: `data/adm_s_modsecurity_get.csv` (`Text,Label`).
- Split: `data/adm_s_split.csv` (90/10, seed 42).
- Model: `bert-base-uncased`, one regression output.
- Output: `models/reward_model_modsec/`.
- The first run downloads `bert-base-uncased` into `.hf_cache/`.

The committed final ADM-S is already in `models/reward_model_modsec/`; retraining
is optional for reproduction.

## Stage 2: PPO-S

```bash
bash train/run_ppo_s.sh
```

Equivalent command:

```bash
python train/train_ppo_modsec.py \
  --reward-model models/reward_model_modsec \
  --output-dir runs/ppo_s_modsec_get \
  --seed-file data/adv_malicious.csv \
  --obs-model models/roberta-large \
  --init-weights runs/ppo_shared_init/init_policy.pth \
  --seed 42 --max-steps 10240 --workers 32
```

- Reward judge: target ADM-S.
- Output: `runs/ppo_s_modsec_get/ppo_agent_final.pth`.
- The committed copy is `models/ppo_s.pth`.

## Stage 3: aggregate PPO

```bash
bash train/run_ppo_g.sh
```

Equivalent command:

```bash
python train/train_ppo_modsec.py \
  --reward-model models/reward_model_aggregate \
  --output-dir runs/ppo_g_aggregate \
  --seed-file data/adv_malicious.csv \
  --obs-model models/roberta-large \
  --init-weights runs/ppo_shared_init/init_policy.pth \
  --seed 42 --max-steps 10240 --workers 32
```

- Reward judge: aggregate ADM-G.
- Output: `runs/ppo_g_aggregate/ppo_agent_final.pth`.
- The committed copy is `models/ppo_aggregate.pth`.

## Shared initialization

Both PPO runs must start from the same weights:

```bash
python train/train_ppo_modsec.py \
  --init-only \
  --output-dir runs/ppo_shared_init \
  --seed 42
```

The launch scripts create it automatically if it is missing.

## Fixed PPO configuration

```text
seed=42
max_steps=10240
workers=32
lr=1e-5
gamma=0.99
eps_clip=0.2
k_epochs=20
batch_size=1024
update_timestep=1024
max_retries=2
action_dim=23
state_dim=1047
```

The only intended difference between PPO-S and aggregate PPO is
`--reward-model`.

## Checkpoints

Each run directory contains:

```text
runs/<run>/
├── init_policy.pth       # shared initial weights
├── ppo_agent_final.pth   # final policy
├── metrics.jsonl         # training metrics
└── run_config.json       # exact CLI/config snapshot
```

The release copies are:

```text
models/ppo_s.pth
models/ppo_aggregate.pth
models/reward_model_modsec/
models/reward_model_aggregate/
```

## Hardware

A CUDA GPU is strongly recommended.  The observation encoder is
`roberta-large` (about 1.4 GB); the reward model is about 0.4 GB.  Training
also keeps Adam states, so plan for several GB of GPU memory.  Inference can
run on CPU, but it is much slower.
