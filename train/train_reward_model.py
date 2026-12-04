# Standalone copy of ReMIX-Code-and-Data/ReMIX/training/reward_model/train_reward_model.py
# Only change: save_total_limit 2 -> 1 to limit checkpoint disk use.
# Usage: pass --data-file and --output-dir; see README.md.

import argparse
from pathlib import Path

import pandas as pd
import numpy as np
import torch
from sklearn.model_selection import train_test_split
from transformers import (
    BertTokenizer, 
    BertForSequenceClassification, 
    Trainer, 
    TrainingArguments,
    DataCollatorWithPadding
)
from torch.utils.data import Dataset

# ================= Configuration =================
BASE = Path(__file__).resolve().parent.parent
DATA_FILE = BASE / "data" / "adm_s_modsecurity_get.csv"
MODEL_NAME = "bert-base-uncased"
OUTPUT_DIR = BASE / "models" / "reward_model_modsec"
MAX_LEN = 128
BATCH_SIZE = 16
EPOCHS = 5
SEED = 42
FP16 = torch.cuda.is_available()

# ================= Dataset =================
class WAFRegressionDataset(Dataset):
    def __init__(self, texts, labels, tokenizer, max_len=128):
        self.texts = texts
        self.labels = labels
        self.tokenizer = tokenizer
        self.max_len = max_len

    def __len__(self):
        return len(self.texts)

    def __getitem__(self, idx):
        text = str(self.texts[idx])
        label = float(self.labels[idx])  # Ensure a float label

        encoding = self.tokenizer(
            text,
            add_special_tokens=True,
            max_length=self.max_len,
            return_token_type_ids=False,
            padding="max_length",
            truncation=True,
            return_attention_mask=True,
            return_tensors='pt',
        )

        return {
            'input_ids': encoding['input_ids'].flatten(),
            'attention_mask': encoding['attention_mask'].flatten(),
            # Regression labels must be floating-point values.
            'labels': torch.tensor(label, dtype=torch.float)
        }

# ================= Evaluation metric (MSE) =================
def compute_metrics(eval_pred):
    predictions, labels = eval_pred
    predictions = predictions[:, 0]
    # Compute mean squared error (MSE).
    mse = ((predictions - labels) ** 2).mean()
    return {"mse": mse}

# ================= Main training flow =================
def train():
    print(f"[*] Loading data from {DATA_FILE}...")
    try:
        # Prefer utf-8-sig so a leading BOM is handled automatically.
        df = pd.read_csv(DATA_FILE, encoding='utf-8-sig')
    except:
        # Fall back to the default CSV encoding if needed.
        df = pd.read_csv(DATA_FILE)

    # Print the columns discovered in the CSV.
    print(f"[*] Actual columns in CSV: {df.columns.tolist()}")

    # Normalize column names by trimming whitespace.
    df.columns = [c.strip() for c in df.columns]

    # Accept common text-column names such as payload, text, or content.
    target_col = next((c for c in df.columns if c.lower() in ['text', 'payload', 'content']), None)
    
    # Keep the explicit payload fallback for compatibility.
    if not target_col and 'payload' in df.columns:
        target_col = 'payload'

    if not target_col:
        print(f"[!] Error: Could not find payload column.")
        print(f"    Available columns: {df.columns.tolist()}")
        print("    Please rename your CSV column to 'text' or 'payload'.")
        return

    print(f"[*] Target column identified: '{target_col}'")

    # Split into 90% training and 10% validation data.
    train_texts, val_texts, train_labels, val_labels = train_test_split(
        df[target_col].tolist(), 
        df['Label'].tolist(), 
        test_size=0.1, 
        random_state=42
    )
    
    print(f"[*] Training samples: {len(train_texts)}, Validation samples: {len(val_texts)}")

    # Load the tokenizer.
    tokenizer = BertTokenizer.from_pretrained(MODEL_NAME)

    # Build the datasets.
    train_dataset = WAFRegressionDataset(train_texts, train_labels, tokenizer, MAX_LEN)
    val_dataset = WAFRegressionDataset(val_texts, val_labels, tokenizer, MAX_LEN)

    # Load a one-output regression model.
    print("[*] Initializing BERT model for regression...")
    model = BertForSequenceClassification.from_pretrained(
        MODEL_NAME, 
        num_labels=1, 
        problem_type="regression"
    )

    # Training parameters
    training_args = TrainingArguments(
        output_dir=OUTPUT_DIR,
        num_train_epochs=EPOCHS,              # Train for five epochs.
        per_device_train_batch_size=BATCH_SIZE,
        per_device_eval_batch_size=BATCH_SIZE,
        warmup_steps=100,
        weight_decay=0.01,
        logging_dir='./logs',
        logging_steps=50,
        eval_strategy="epoch",
        save_strategy="epoch",
        load_best_model_at_end=True,     # Restore the best validation checkpoint.
        metric_for_best_model="mse",     # Select by validation MSE.
        greater_is_better=False,         # Lower MSE is better.
        fp16=FP16,
        seed=SEED,
        data_seed=SEED,                       # Keep data shuffling reproducible.
        save_total_limit=1,              # Reconstructed copy: keep one checkpoint (4 GB disk headroom).
        report_to="none"                 # Disable external reporting.
    )

    # Initialize the Trainer.
    trainer = Trainer(
        model=model,
        args=training_args,
        train_dataset=train_dataset,
        eval_dataset=val_dataset,
        compute_metrics=compute_metrics,
        #tokenizer=tokenizer
    )

    # Start training.
    print("[*] Starting training...")
    trainer.train()

    # Save the final model.
    print(f"[*] Saving final model to {OUTPUT_DIR}...")
    trainer.save_model(OUTPUT_DIR)
    tokenizer.save_pretrained(OUTPUT_DIR)
    print("[✓] Training complete.")

def validate_data():
    df = pd.read_csv(DATA_FILE, encoding="utf-8-sig")
    df.columns = [str(c).strip() for c in df.columns]
    target_col = next((c for c in df.columns if c.lower() in {"text", "payload", "content"}), None)
    if target_col is None or "Label" not in df.columns:
        raise ValueError(f"Expected a text/payload column and Label; got {df.columns.tolist()}")
    labels = pd.to_numeric(df["Label"], errors="raise")
    if df[target_col].isna().any() or labels.isna().any():
        raise ValueError("Dataset contains missing text or labels")
    print(f"rows={len(df)} text_column={target_col} label_min={labels.min():.4f} label_max={labels.max():.4f}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train the BERT WAF reward-model regressor.")
    parser.add_argument("--data-file", type=Path, default=DATA_FILE)
    parser.add_argument("--model-name", default=MODEL_NAME, help="Hugging Face model ID or local model directory")
    parser.add_argument("--output-dir", type=Path, default=OUTPUT_DIR)
    parser.add_argument("--max-len", type=int, default=MAX_LEN)
    parser.add_argument("--batch-size", type=int, default=BATCH_SIZE)
    parser.add_argument("--epochs", type=int, default=EPOCHS)
    parser.add_argument("--seed", type=int, default=SEED)
    parser.add_argument("--validate-only", action="store_true")
    precision = parser.add_mutually_exclusive_group()
    precision.add_argument("--fp16", dest="fp16", action="store_true")
    precision.add_argument("--no-fp16", dest="fp16", action="store_false")
    parser.set_defaults(fp16=FP16)
    args = parser.parse_args()
    DATA_FILE = args.data_file.expanduser().resolve()
    MODEL_NAME = args.model_name
    OUTPUT_DIR = args.output_dir.expanduser().resolve()
    MAX_LEN = args.max_len
    BATCH_SIZE = args.batch_size
    EPOCHS = args.epochs
    SEED = args.seed
    FP16 = bool(args.fp16)
    validate_data()
    if not args.validate_only:
        train()
