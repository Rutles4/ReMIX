import torch
import torch.nn as nn
from torch.distributions import Categorical
from prompt_library import lib

class PPOActorCritic(nn.Module):
    def __init__(self, input_dim=1047, action_dim=None, hidden_dim=1024):
        """
        RoBERTa-Large policy network
        :param input_dim: 1047 (RoBERTa 1024 + Action 23)
        :param hidden_dim: 1024 (wide layers to preserve information)
        """
        super(PPOActorCritic, self).__init__()

        if action_dim is None:
            action_dim = lib.action_dim

        # =====================================================
        # 1. Actor network
        # =====================================================
        self.actor = nn.Sequential(
            # Layer 1
            nn.Linear(input_dim, hidden_dim),
            nn.LayerNorm(hidden_dim),
            nn.Tanh(),
            
            # Layer 2
            nn.Linear(hidden_dim, hidden_dim),
            nn.LayerNorm(hidden_dim),
            nn.Tanh(),
            
            # Layer 3
            nn.Linear(hidden_dim, hidden_dim // 2), 
            nn.LayerNorm(hidden_dim // 2),
            nn.Tanh(),
            
            # Output
            nn.Linear(hidden_dim // 2, action_dim),
            nn.Softmax(dim=-1)
        )

        # =====================================================
        # 2. Critic network
        # =====================================================
        self.critic = nn.Sequential(
            # Layer 1
            nn.Linear(input_dim, hidden_dim),
            nn.LayerNorm(hidden_dim),
            nn.Tanh(),
            
            # Layer 2
            nn.Linear(hidden_dim, hidden_dim),
            nn.LayerNorm(hidden_dim),
            nn.Tanh(),
            
            # Layer 3
            nn.Linear(hidden_dim, hidden_dim // 2),
            nn.LayerNorm(hidden_dim // 2),
            nn.Tanh(),
            
            # Output
            nn.Linear(hidden_dim // 2, 1)
        )

    def get_action(self, state):
        action_probs = self.actor(state)
        dist = Categorical(action_probs)
        action = dist.sample()
        log_prob = dist.log_prob(action)
        value = self.critic(state)
        return action, log_prob, dist.entropy(), value

    def evaluate(self, state, action):
        action_probs = self.actor(state)
        dist = Categorical(action_probs)
        action_log_probs = dist.log_prob(action)
        dist_entropy = dist.entropy()
        state_values = self.critic(state)
        return action_log_probs, state_values, dist_entropy