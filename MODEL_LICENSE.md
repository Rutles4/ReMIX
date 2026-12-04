# Model license

## Reward models

`models/reward_model_aggregate/` and `models/reward_model_modsec/` are
fine-tuned BERT regression checkpoints.  They are distributed under the
Apache License 2.0, inherited from `bert-base-uncased`.

The checkpoints are provided for research and benchmarking.  They are not
warranted for production security decisions.

## PPO policies

`models/ppo_s.pth` and `models/ppo_aggregate.pth` are project-trained policy
weights and are distributed under the MIT License (see `LICENSE`).

## RoBERTa-large

`models/roberta-large/` is not distributed in this repository.  The download
script fetches `FacebookAI/roberta-large`, which is governed by its own MIT
license.  Review that license before redistribution.
