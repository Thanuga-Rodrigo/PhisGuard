# preprocessing.py

import re
import string
from transformers import AutoTokenizer

class SMSPreprocessor:
    def __init__(self):
        self.tokenizer = AutoTokenizer.from_pretrained('google/mobilebert-uncased')
    
    def clean_text(self, text):
        """
        Clean SMS text while preserving phishing indicators
        """
        # Convert to lowercase
        text = text.lower()
        
        # Remove extra whitespace
        text = re.sub(r'\s+', ' ', text).strip()
        
        # Preserve URLs (important for phishing detection)
        # Don't remove them, just normalize
        text = re.sub(r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\\(\\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+', 
                     ' URL ', text)
        
        return text
    
    def extract_features(self, text):
        """
        Extract additional features for hybrid model
        """
        features = {
            'has_url': 1 if 'http' in text.lower() else 0,
            'has_phone': 1 if re.search(r'\d{10}', text) else 0,
            'urgency_words': sum(1 for word in ['urgent', 'immediate', 'act now', 'expires'] 
                                if word in text.lower()),
            'length': len(text),
            'num_special_chars': sum(1 for char in text if char in string.punctuation)
        }
        return features
    
    def tokenize(self, text, max_length=128):
        """
        Tokenize text for MobileBERT
        """
        encoding = self.tokenizer(
            text,
            max_length=max_length,
            padding='max_length',
            truncation=True,
            return_tensors='pt'
        )
        return encoding

if __name__ == "__main__":
    import pandas as pd
    
    # Usage example
    preprocessor = SMSPreprocessor()
    
    # Load combined dataset
    df = pd.read_csv('datasets/processed/combined_dataset.csv')
    
    # Clean text
    df['cleaned_text'] = df['text'].apply(preprocessor.clean_text)
    
    # Save preprocessed dataset
    df.to_csv('datasets/processed/preprocessed_dataset.csv', index=False)
    
    print(f"Preprocessing complete. Saved {len(df)} samples to preprocessed_dataset.csv")