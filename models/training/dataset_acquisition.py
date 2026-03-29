# dataset_acquisition.py

import pandas as pd
import os
from pathlib import Path

def check_dataset_exists():
    """
    Check if dataset file exists
    """
    dataset_path = 'datasets/raw/sms_spam.csv'
    if not os.path.exists(dataset_path):
        print(f"❌ Dataset not found at: {dataset_path}")
        print("Please run: ./download_dataset.sh")
        return False
    return True
        
def load_datasets():
    """
    Load all datasets and combine into unified format
    """
    print("📂 Loading dataset from datasets/raw/sms_spam.csv...")
    
    # Try different encodings
    try:
        df_spam = pd.read_csv('datasets/raw/sms_spam.csv', encoding='utf-8')
    except:
        try:
            df_spam = pd.read_csv('datasets/raw/sms_spam.csv', encoding='latin-1')
        except Exception as e:
            print(f"❌ Error reading dataset: {e}")
            return None
    
    print(f"✅ Loaded {len(df_spam)} messages")
    
    # Standardize columns: ['text', 'label', 'source']
    # Check what columns we have
    print(f"   Columns: {df_spam.columns.tolist()}")
    
    # The CSV should have 'label' and 'message' columns
    if 'message' not in df_spam.columns:
        # Maybe the columns are different
        if len(df_spam.columns) >= 2:
            df_spam.columns = ['label', 'message']
    
    combined_df = pd.DataFrame({
        'text': df_spam['message'],
        'label': df_spam['label'].map({'ham': 0, 'spam': 1}),
        'source': 'sms_spam_collection'
    })
    
    print(f"   Legitimate (ham): {len(combined_df[combined_df['label']==0])}")
    print(f"   Phishing (spam): {len(combined_df[combined_df['label']==1])}")
    
    return combined_df

if __name__ == "__main__":
    print("=" * 60)
    print("Dataset Acquisition & Preparation")
    print("=" * 60)
    print("")
    
    # Check if dataset exists
    if not check_dataset_exists():
        exit(1)
    
    # Load datasets
    df = load_datasets()
    
    if df is None:
        print("❌ Failed to load dataset")
        exit(1)
    
    # Ensure output directory exists
    os.makedirs('datasets/processed', exist_ok=True)
    
    # Save combined dataset
    output_path = 'datasets/processed/combined_dataset.csv'
    df.to_csv(output_path, index=False)
    
    print("")
    print("=" * 60)
    print(f"✅ Dataset saved to: {output_path}")
    print(f"   Total samples: {len(df)}")
    print("=" * 60)