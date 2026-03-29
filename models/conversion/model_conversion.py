"""
PhisGuard Model Conversion: PyTorch MobileBERT → ONNX
Exports the trained model and vocabulary for Android on-device inference.
"""

import os
import sys
import json
import torch
from pathlib import Path

# Add project root
project_root = Path(__file__).parent.parent.parent
sys.path.insert(0, str(project_root))

from transformers import MobileBertForSequenceClassification, AutoTokenizer


def convert_to_onnx():
    print("=" * 60)
    print("PhisGuard: MobileBERT → ONNX Conversion")
    print("=" * 60)

    model_path = str(project_root / 'models' / 'saved_models' / 'mobilebert_phishing')
    onnx_output_dir = str(project_root / 'models' / 'onnx')
    assets_output_dir = str(project_root / 'android_app' / 'app' / 'src' / 'main' / 'assets')

    os.makedirs(onnx_output_dir, exist_ok=True)
    os.makedirs(assets_output_dir, exist_ok=True)

    # ── Step 1: Load the trained PyTorch model ───────────────────
    print("\n📦 Loading trained MobileBERT model...")
    model = MobileBertForSequenceClassification.from_pretrained(model_path)
    tokenizer = AutoTokenizer.from_pretrained(model_path)
    model.eval()
    print("✅ Model loaded")

    # ── Step 2: Export vocab.txt for Android tokenizer ───────────
    print("\n📝 Exporting vocabulary...")
    vocab = tokenizer.get_vocab()
    # Sort by token ID
    sorted_vocab = sorted(vocab.items(), key=lambda x: x[1])

    vocab_path = os.path.join(assets_output_dir, 'vocab.txt')
    with open(vocab_path, 'w', encoding='utf-8') as f:
        for token, _ in sorted_vocab:
            f.write(f"{token}\n")
    print(f"✅ Vocabulary exported: {vocab_path} ({len(sorted_vocab)} tokens)")

    # ── Step 3: Export to ONNX ───────────────────────────────────
    print("\n🔄 Exporting to ONNX...")
    max_length = 128

    # Create dummy input
    dummy_text = "This is a test message for phishing detection"
    dummy_input = tokenizer(
        dummy_text,
        max_length=max_length,
        padding='max_length',
        truncation=True,
        return_tensors='pt'
    )

    input_ids = dummy_input['input_ids']
    attention_mask = dummy_input['attention_mask']

    onnx_path = os.path.join(onnx_output_dir, 'phishing_detector.onnx')
    android_onnx_path = os.path.join(assets_output_dir, 'phishing_detector.onnx')

    with torch.no_grad():
        torch.onnx.export(
            model,
            (input_ids, attention_mask),
            onnx_path,
            input_names=['input_ids', 'attention_mask'],
            output_names=['logits'],
            dynamic_axes={
                'input_ids': {0: 'batch_size'},
                'attention_mask': {0: 'batch_size'},
                'logits': {0: 'batch_size'}
            },
            opset_version=14,
            do_constant_folding=True
        )

    print(f"✅ ONNX model exported: {onnx_path}")

    # ── Step 4: Validate ONNX model ────────────────────────────
    print("\n🔍 Validating ONNX model...")
    import onnx
    onnx_model = onnx.load(onnx_path)
    onnx.checker.check_model(onnx_model)
    print("✅ ONNX model is valid")

    # ── Step 5: Test ONNX inference ────────────────────────────
    print("\n🧪 Testing ONNX inference...")
    import onnxruntime as ort

    session = ort.InferenceSession(onnx_path)

    test_messages = [
        ("URGENT: Your bank account suspended! Verify now: http://bit.ly/fake", True),
        ("Hi, are we still meeting for lunch tomorrow at 12pm?", False),
        ("Congratulations! You won a prize. Claim here: http://tinyurl.com/win", True),
        ("Your order has been shipped. Estimated delivery: March 31.", False),
    ]

    print(f"\n{'Message':<65} {'Expected':>10} {'Got':>10} {'Conf':>8}")
    print("-" * 98)

    all_correct = True
    for msg, expected_phishing in test_messages:
        inputs = tokenizer(
            msg, max_length=max_length, padding='max_length',
            truncation=True, return_tensors='np'
        )
        outputs = session.run(None, {
            'input_ids': inputs['input_ids'],
            'attention_mask': inputs['attention_mask']
        })
        logits = outputs[0][0]
        import numpy as np
        probs = np.exp(logits) / np.sum(np.exp(logits))  # softmax
        predicted = int(np.argmax(probs))
        confidence = probs[predicted]
        is_phishing = predicted == 1

        status = "✅" if is_phishing == expected_phishing else "❌"
        if is_phishing != expected_phishing:
            all_correct = False

        print(f"{status} {msg[:62]:<63} {'Phish' if expected_phishing else 'Legit':>10} "
              f"{'Phish' if is_phishing else 'Legit':>10} {confidence:>7.2%}")

    if all_correct:
        print("\n✅ All test predictions correct!")
    else:
        print("\n⚠️  Some predictions differ from expected (model may need more training)")

    # ── Step 6: Copy ONNX model to Android assets ──────────────
    print(f"\n📱 Copying ONNX model to Android assets...")
    import shutil
    shutil.copy2(onnx_path, android_onnx_path)

    onnx_size_mb = os.path.getsize(onnx_path) / (1024 * 1024)
    vocab_size_kb = os.path.getsize(vocab_path) / 1024

    print(f"\n{'=' * 60}")
    print("✅ Conversion complete!")
    print(f"{'=' * 60}")
    print(f"\n  ONNX model:  {android_onnx_path}")
    print(f"  Model size:  {onnx_size_mb:.1f} MB")
    print(f"  Vocab file:  {vocab_path}")
    print(f"  Vocab size:  {vocab_size_kb:.0f} KB ({len(sorted_vocab)} tokens)")
    print(f"\n  Android assets ready at:")
    print(f"    {assets_output_dir}/")
    print(f"    ├── phishing_detector.onnx")
    print(f"    └── vocab.txt")


if __name__ == "__main__":
    try:
        convert_to_onnx()
    except Exception as e:
        print(f"\n❌ Error: {e}")
        import traceback
        traceback.print_exc()