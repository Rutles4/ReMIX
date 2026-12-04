#!/usr/bin/env python3
"""PPO trainer for the ModSecurity-GET single-target ADM (P4, ModSecurity half).

This is a standalone copy of the original `train_ppo.py` loop with the changes
needed for a controlled P4 run:

  * CLI-selectable reward model (aggregate ADM-G or ModSecurity ADM-S)
  * from-scratch training by default (does NOT resume from step 4096)
  * explicit Python/NumPy/PyTorch/CUDA seed
  * a saved initial policy so PPO-G and PPO-S can start from identical weights
  * run-local checkpoints, metrics.jsonl and run_config.json
  * no training-time ModSecurity query: the reward model is the surrogate judge

The reward shaping, 23-action space, state encoder, PPO hyperparameters and
environment semantics are kept identical to the original trainer.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import numpy as np
import pandas as pd
import torch
import torch.nn as nn
import torch.optim as optim
from torch.utils.data import BatchSampler, SubsetRandomSampler
from tqdm import tqdm

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent  # /root/autodl-tmp/ppo_modsec_train
CODE = ROOT / "core"
if str(CODE) not in sys.path:
    sys.path.insert(0, str(CODE))

from policy_net import PPOActorCritic  # noqa: E402
from prompt_library import lib  # noqa: E402
from waf_env_semantic import SemanticWAFEnv  # noqa: E402

MSE_LOSS = nn.MSELoss()
DEFAULT_SEED_FILE = ROOT / "data" / "adv_malicious.csv"
DEFAULT_OBS_MODEL = ROOT / "models" / "roberta-large"
DEFAULT_AGGREGATE_ADM = ROOT / "models" / "reward_model_aggregate"


def set_seed(seed: int) -> None:
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    torch.cuda.manual_seed_all(seed)
    os.environ["PYTHONHASHSEED"] = str(seed)
    torch.backends.cudnn.deterministic = True
    torch.backends.cudnn.benchmark = False
    try:
        torch.use_deterministic_algorithms(True, warn_only=True)
    except Exception:
        pass


def load_seeds(filepath: Path) -> list[str]:
    try:
        frame = pd.read_csv(filepath, encoding="utf-8", encoding_errors="ignore")
        column = next(
            (c for c in frame.columns if c.lower() in {"text", "payload", "content"}),
            frame.columns[0],
        )
        seeds = frame[column].dropna().astype(str).tolist()
    except Exception as exc:
        raise SystemExit(f"failed to load seed file {filepath}: {exc}") from exc
    if not seeds:
        raise SystemExit(f"seed file is empty: {filepath}")
    return seeds


class Memory:
    def __init__(self) -> None:
        self.actions: list[torch.Tensor] = []
        self.states: list[torch.Tensor] = []
        self.logprobs: list[torch.Tensor] = []
        self.rewards: list[float] = []
        self.is_terminals: list[bool] = []

    def clear(self) -> None:
        self.actions.clear()
        self.states.clear()
        self.logprobs.clear()
        self.rewards.clear()
        self.is_terminals.clear()


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reward-model", type=Path, default=None,
                        help="ADM directory: aggregate ADM-G or ModSecurity ADM-S")
    parser.add_argument("--output-dir", type=Path, required=True,
                        help="run-local output directory")
    parser.add_argument("--seed-file", type=Path, default=DEFAULT_SEED_FILE)
    parser.add_argument("--obs-model", type=Path, default=DEFAULT_OBS_MODEL)
    parser.add_argument("--device", default="cuda" if torch.cuda.is_available() else "cpu")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--max-steps", type=int, default=10240)
    parser.add_argument("--workers", type=int, default=32)
    parser.add_argument("--lr", type=float, default=1e-5)
    parser.add_argument("--gamma", type=float, default=0.99)
    parser.add_argument("--eps-clip", type=float, default=0.2)
    parser.add_argument("--k-epochs", type=int, default=20)
    parser.add_argument("--batch-size", type=int, default=1024)
    parser.add_argument("--update-timestep", type=int, default=1024)
    parser.add_argument("--max-retries", type=int, default=2)
    parser.add_argument("--checkpoint-every", type=int, default=1024)
    parser.add_argument("--init-weights", type=Path, default=None,
                        help="shared initial policy .pth; use the same file for PPO-G and PPO-S")
    parser.add_argument("--init-only", action="store_true",
                        help="create and save the initial policy, then exit")
    parser.add_argument("--resume", type=Path, default=None,
                        help="resume from a run-local checkpoint (not for formal P4 pairing)")
    parser.add_argument("--start-step", type=int, default=0)
    return parser.parse_args()


def load_state_dict(path: Path, device: torch.device) -> dict:
    return torch.load(path, map_location=device, weights_only=True)


def main() -> None:
    args = parse_args()
    if not args.init_only and args.reward_model is None:
        raise SystemExit("--reward-model is required unless --init-only is used")
    set_seed(args.seed)

    output_dir = args.output_dir.resolve()
    checkpoint_dir = output_dir / "checkpoints"
    checkpoint_dir.mkdir(parents=True, exist_ok=True)
    metrics_path = output_dir / "metrics.jsonl"

    device = torch.device(args.device)
    print(f"[*] PPO trainer | device={device} seed={args.seed} workers={args.workers}")
    print(f"[*] reward_model={args.reward_model.resolve() if args.reward_model else '<init-only>'}")
    print(f"[*] output_dir={output_dir}")

    policy = PPOActorCritic(input_dim=1047, action_dim=lib.action_dim, hidden_dim=1024).to(device)
    policy_old = PPOActorCritic(input_dim=1047, action_dim=lib.action_dim, hidden_dim=1024).to(device)

    if args.init_weights is not None:
        init_path = args.init_weights.resolve()
        if not init_path.exists():
            raise SystemExit(f"init weights not found: {init_path}")
        init_state = load_state_dict(init_path, device)
        policy.load_state_dict(init_state)
        policy_old.load_state_dict(init_state)
        init_source = str(init_path)
        copied_init = output_dir / "init_policy.pth"
        if init_path.resolve() != copied_init.resolve():
            torch.save(policy.state_dict(), copied_init)
        print(f"[*] loaded shared init: {init_path}")
        print(f"[*] copied init for provenance: {copied_init}")
    else:
        init_source = "fresh-random"
        policy_old.load_state_dict(policy.state_dict())
        init_path = output_dir / "init_policy.pth"
        torch.save(policy.state_dict(), init_path)
        print(f"[*] saved fresh init: {init_path}")

    if args.init_only:
        print("[✓] init-only complete")
        return

    start_step = args.start_step
    if args.resume is not None:
        resume_path = args.resume.resolve()
        resume_state = load_state_dict(resume_path, device)
        policy.load_state_dict(resume_state)
        policy_old.load_state_dict(resume_state)
        if start_step <= 0:
            digits = "".join(ch for ch in resume_path.stem if ch.isdigit())
            start_step = int(digits) if digits else 0
        print(f"[*] resumed from {resume_path} at step {start_step}")

    optimizer = optim.Adam(policy.parameters(), lr=args.lr)
    seeds = load_seeds(args.seed_file)
    print(f"[*] seeds={len(seeds)} from {args.seed_file.resolve()}")

    run_config = {
        "purpose": "P4 ModSecurity-half PPO training",
        "reward_model": str(args.reward_model.resolve()),
        "seed_file": str(args.seed_file.resolve()),
        "obs_model": str(args.obs_model.resolve()),
        "device": str(device),
        "seed": args.seed,
        "max_steps": args.max_steps,
        "workers": args.workers,
        "lr": args.lr,
        "gamma": args.gamma,
        "eps_clip": args.eps_clip,
        "k_epochs": args.k_epochs,
        "batch_size": args.batch_size,
        "update_timestep": args.update_timestep,
        "max_retries": args.max_retries,
        "checkpoint_every": args.checkpoint_every,
        "init_source": init_source,
        "start_step": start_step,
        "note": "No ModSecurity query during training; the ADM is the surrogate judge.",
    }
    (output_dir / "run_config.json").write_text(
        json.dumps(run_config, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )

    env = SemanticWAFEnv(
        reward_model_path=str(args.reward_model.resolve()),
        device=device,
        max_retries=args.max_retries,
        obs_model_path=str(args.obs_model.resolve()),
    )

    memory = Memory()
    current_payloads = [random.choice(seeds) for _ in range(args.workers)]
    pbar = tqdm(total=args.max_steps, desc="PPO-S training", initial=start_step)
    total_steps_done = start_step
    update_index = 0
    started = time.time()
    window_successes = 0
    window_terminals = 0
    window_status_counts: dict[str, int] = {}
    executor = ThreadPoolExecutor(max_workers=args.workers)

    try:
        while total_steps_done < args.max_steps:
            states_list = [env._get_embedding(payload) for payload in current_payloads]
            batch_states = torch.cat(states_list, dim=0).to(device)

            with torch.no_grad():
                actions, log_probs, _, _ = policy_old.get_action(batch_states)

            def thread_worker(idx: int):
                payload = current_payloads[idx]
                action_id = int(actions[idx].item())
                next_state, reward, done, info = env.step(payload, action_id)
                return idx, next_state, reward, done, info

            futures = [executor.submit(thread_worker, i) for i in range(args.workers)]

            for future in futures:
                idx, next_state, reward, done, info = future.result()
                memory.states.append(batch_states[idx].unsqueeze(0))
                memory.actions.append(actions[idx])
                memory.logprobs.append(log_probs[idx])
                memory.rewards.append(reward)
                memory.is_terminals.append(done)

                status = str(info.get("status", "unknown"))
                window_status_counts[status] = window_status_counts.get(status, 0) + 1
                if done:
                    window_terminals += 1
                    if info.get("score", 1.0) < 0.1:
                        window_successes += 1
                        tqdm.write(
                            f"[+] bypass success reward={reward:.2f} "
                            f"payload={info.get('payload', '')[:80]!r}"
                        )
                    current_payloads[idx] = random.choice(seeds)
                else:
                    current_payloads[idx] = (
                        info["payload"] if info.get("status") == "success" else current_payloads[idx]
                    )

                total_steps_done += 1
                pbar.update(1)

                if len(memory.states) >= args.update_timestep:
                    rewards_to_go: list[float] = []
                    discounted_reward = 0.0
                    for reward_i, terminal_i in zip(reversed(memory.rewards), reversed(memory.is_terminals)):
                        if terminal_i:
                            discounted_reward = 0.0
                        discounted_reward = reward_i + args.gamma * discounted_reward
                        rewards_to_go.insert(0, discounted_reward)

                    rewards_tensor = torch.tensor(rewards_to_go, dtype=torch.float32, device=device)
                    rewards_tensor = (rewards_tensor - rewards_tensor.mean()) / (
                        rewards_tensor.std() + 1e-7
                    )
                    old_states = torch.cat(memory.states, dim=0).detach()
                    old_actions = torch.stack(memory.actions).detach()
                    old_logprobs = torch.stack(memory.logprobs).detach()

                    for _ in range(args.k_epochs):
                        sampler = BatchSampler(
                            SubsetRandomSampler(range(len(old_states))),
                            args.batch_size,
                            drop_last=False,
                        )
                        for indices in sampler:
                            idx_tensor = torch.tensor(indices, device=device)
                            mb_states = old_states[idx_tensor]
                            mb_actions = old_actions[idx_tensor]
                            mb_logprobs = old_logprobs[idx_tensor]
                            mb_rewards = rewards_tensor[idx_tensor]

                            logprobs, state_values, dist_entropy = policy.evaluate(mb_states, mb_actions)
                            state_values = torch.squeeze(state_values)
                            ratios = torch.exp(logprobs - mb_logprobs)
                            advantages = mb_rewards - state_values.detach()
                            surr1 = ratios * advantages
                            surr2 = torch.clamp(ratios, 1 - args.eps_clip, 1 + args.eps_clip) * advantages
                            loss = (
                                -torch.min(surr1, surr2)
                                + 0.5 * MSE_LOSS(state_values, mb_rewards)
                                - 0.01 * dist_entropy
                            )
                            optimizer.zero_grad()
                            loss.mean().backward()
                            optimizer.step()

                    policy_old.load_state_dict(policy.state_dict())
                    update_index += 1
                    metrics = {
                        "update": update_index,
                        "step": total_steps_done,
                        "wall_time_sec": round(time.time() - started, 1),
                        "mean_reward": float(np.mean(memory.rewards)),
                        "successes": window_successes,
                        "terminals": window_terminals,
                        "status_counts": window_status_counts,
                        "memory_size": len(memory.rewards),
                    }
                    with metrics_path.open("a", encoding="utf-8") as stream:
                        stream.write(json.dumps(metrics, ensure_ascii=False) + "\n")
                    tqdm.write(
                        f"[*] update={update_index} step={total_steps_done} "
                        f"successes={window_successes} mean_reward={metrics['mean_reward']:.3f}"
                    )
                    window_successes = 0
                    window_terminals = 0
                    window_status_counts = {}
                    memory.clear()
                    if total_steps_done % args.checkpoint_every == 0:
                        checkpoint = checkpoint_dir / f"step_{total_steps_done:05d}.pth"
                        torch.save(policy.state_dict(), checkpoint)
    finally:
        executor.shutdown(wait=True)
        pbar.close()

    final_path = output_dir / "ppo_agent_final.pth"
    torch.save(policy.state_dict(), final_path)
    print(f"[✓] training complete | final={final_path}")


if __name__ == "__main__":
    main()
