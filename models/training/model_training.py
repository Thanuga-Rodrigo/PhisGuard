# model_training.py

import pandas as pd
import torch
from torch.utils.data import Dataset, DataLoader
from transformers import MobileBertForSequenceClassification, AutoTokenizer
from torch.optim import AdamW
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, precision_recall_fscore_support
import time
import os
import sys

class SMSDataset(Dataset):
    def __init__(self, texts, labels, tokenizer, max_length=128):
        self.encodings = tokenizer(texts, truncation=True, padding=True, 
                                   max_length=max_length, return_tensors='pt')
        self.labels = torch.tensor(labels)
    
    def __len__(self):
        return len(self.labels)
    
    def __getitem__(self, idx):
        item = {key: val[idx] for key, val in self.encodings.items()}
        item['labels'] = self.labels[idx]
        return item

def evaluate_model(model, test_dataset, device):
    model.eval()
    test_loader = DataLoader(test_dataset, batch_size=16)
    
    predictions = []
    true_labels = []
    
    with torch.no_grad():
        for batch in test_loader:
            input_ids = batch['input_ids'].to(device)
            attention_mask = batch['attention_mask'].to(device)
            labels = batch['labels'].to(device)
            
            outputs = model(input_ids=input_ids, attention_mask=attention_mask)
            preds = torch.argmax(outputs.logits, dim=1)
            
            predictions.extend(preds.cpu().numpy())
            true_labels.extend(labels.cpu().numpy())
    
    accuracy = accuracy_score(true_labels, predictions)
    precision, recall, f1, _ = precision_recall_fscore_support(
        true_labels, predictions, average='binary'
    )
    
    print(f"      Accuracy:  {accuracy:.4f} ({accuracy*100:.2f}%)")
    print(f"      Precision: {precision:.4f}")
    print(f"      Recall:    {recall:.4f}")
    print(f"      F1-Score:  {f1:.4f}")
    
    return accuracy, precision, recall, f1

def train_mobilebert():
    print("")
    print("=" * 60)
    print("PhishGuard Model Training")
    print("MobileBERT Fine-tuning for SMS Phishing Detection")
    print("=" * 60)
    print("")
    
    # Load preprocessed data
    print("📂 Loading preprocessed data...")
    df = pd.read_csv('datasets/processed/preprocessed_dataset.csv')
    print(f"✅ Loaded {len(df)} samples")
    print("")
    
    # Split dataset
    print("🔀 Splitting dataset...")
    X_train, X_test, y_train, y_test = train_test_split(
        df['cleaned_text'].tolist(),
        df['label'].tolist(),
        test_size=0.2,
        random_state=42,
        stratify=df['label']
    )
    print(f"   Training samples: {len(X_train)}")
    print(f"   Test samples: {len(X_test)}")
    print("")
    
    # Initialize tokenizer and model
    print("🤖 Loading MobileBERT model...")
    tokenizer = AutoTokenizer.from_pretrained('google/mobilebert-uncased')
    model = MobileBertForSequenceClassification.from_pretrained(
        'google/mobilebert-uncased',
        num_labels=2
    )
    print("✅ Model loaded")
    print("")
    
    # Create datasets
    train_dataset = SMSDataset(X_train, y_train, tokenizer)
    test_dataset = SMSDataset(X_test, y_test, tokenizer)
    
    # Training setup
    train_loader = DataLoader(train_dataset, batch_size=16, shuffle=True)
    
    # Use MPS (Apple Silicon GPU) if available, otherwise CUDA, otherwise CPU
    if torch.backends.mps.is_available():
        device = torch.device('mps')
        print("🚀 Using Apple Silicon GPU (MPS) for training")
    elif torch.cuda.is_available():
        device = torch.device('cuda')
        print("🚀 Using NVIDIA GPU (CUDA) for training")
    else:
        device = torch.device('cpu')
        print("💻 Using CPU for training (this will be slower)")
    
    model.to(device)
    
    optimizer = AdamW(model.parameters(), lr=2e-5)
    
    # Training loop
    num_epochs = 3
    print("")
    print("=" * 60)
    print("Starting Training...")
    print(f"Total samples: {len(train_dataset)}")
    print(f"Batches per epoch: {len(train_loader)}")
    print(f"Epochs: {num_epochs}")
    print("=" * 60)
    print("")
    
    training_start = time.time()
    
    for epoch in range(num_epochs):
        epoch_start = time.time()
        model.train()
        total_loss = 0
        
        print(f"📊 Epoch {epoch+1}/{num_epochs}")
        print(f"   Started at: {time.strftime('%H:%M:%S')}")
        
        batch_count = 0
        for batch in train_loader:
            optimizer.zero_grad()
            
            input_ids = batch['input_ids'].to(device)
            attention_mask = batch['attention_mask'].to(device)
            labels = batch['labels'].to(device)
            
            outputs = model(input_ids=input_ids, 
                          attention_mask=attention_mask, 
                          labels=labels)
            
            loss = outputs.loss
            total_loss += loss.item()
            
            loss.backward()
            optimizer.step()
            
            batch_count += 1
            if batch_count % 50 == 0:
                print(f"   Progress: {batch_count}/{len(train_loader)} batches")
        
        epoch_time = time.time() - epoch_start
        avg_loss = total_loss / len(train_loader)
        print(f"   Loss: {avg_loss:.4f}")
        print(f"   Time: {epoch_time:.1f}s")
        print("")
        
        # Evaluate
        print("   Evaluating...")
        evaluate_model(model, test_dataset, device)
        print("")
    
    training_time = time.time() - training_start
    print("=" * 60)
    print(f"✅ Training complete! Total time: {training_time/60:.1f} minutes")
    print("=" * 60)
    print("")
    
    # Save model
    os.makedirs('models/saved_models', exist_ok=True)
    
    print("💾 Saving model...")
    model.save_pretrained('models/saved_models/mobilebert_phishing')
    tokenizer.save_pretrained('models/saved_models/mobilebert_phishing')
    print(f"✅ Model saved to: models/saved_models/mobilebert_phishing/")
    print("")
    
    return model

if __name__ == "__main__":
    print("")
    print("╔══════════════════════════════════════════════════════════════╗")
    print("║          PhishGuard - Model Training Pipeline               ║")
    print("╚══════════════════════════════════════════════════════════════╝")
    print("")
    
    try:
        model = train_mobilebert()
        print("")
        print("╔══════════════════════════════════════════════════════════════╗")
        print("║              Training Complete! 🎉                           ║")
        print("╚══════════════════════════════════════════════════════════════╝")
        print("")
        print("Next steps:")
        print("  1. Start backend API: cd backend/api_intergration && python3 app.py")
        print("  2. Test your model!")
        print("")
    except KeyboardInterrupt:
        print("")
        print("⚠️  Training interrupted by user")
        print("   Progress has been lost. Run again to restart training.")
        sys.exit(1)
    except Exception as e:
        print("")
        print(f"❌ Training failed with error:")
        print(f"   {str(e)}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
