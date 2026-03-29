# model_conversion_pytorch.py
# PyTorch-only model conversion (works without TensorFlow)

import torch
from transformers import MobileBertForSequenceClassification, AutoTokenizer
import os

def convert_to_pytorch_mobile():
    """
    Convert trained MobileBERT model to PyTorch Mobile format (alternative to TFLite)
    This works on macOS ARM without TensorFlow!
    """
    print("=" * 60)
    print("PyTorch Mobile Model Conversion")
    print("=" * 60)
    print("")
    
    model_path = 'models/saved_models/mobilebert_phishing'
    output_dir = 'models/torch_mobile'
    
    # Create output directory
    os.makedirs(output_dir, exist_ok=True)
    
    print("📦 Loading trained model...")
    # Load the trained model
    model = MobileBertForSequenceClassification.from_pretrained(model_path)
    model.eval()
    
    print("✅ Model loaded")
    print("")
    
    # Create example input
    print("🔧 Preparing model for mobile...")
    tokenizer = AutoTokenizer.from_pretrained(model_path)
    example_text = "This is a test message"
    example_input = tokenizer(
        example_text,
        max_length=128,
        padding='max_length',
        truncation=True,
        return_tensors='pt'
    )
    
    # Trace the model
    print("🔄 Tracing model...")
    with torch.no_grad():
        traced_model = torch.jit.trace(
            model,
            (example_input['input_ids'], example_input['attention_mask'])
        )
    
    # Optimize for mobile
    print("⚡ Optimizing for mobile...")
    optimized_model = torch.jit.optimize_for_inference(traced_model)
    
    # Save the model
    output_path = os.path.join(output_dir, 'phishing_detector.ptl')
    print(f"💾 Saving to: {output_path}")
    optimized_model.save(output_path)
    
    # Also save a regular PyTorch model for Android
    torch_path = os.path.join(output_dir, 'phishing_detector.pt')
    torch.save({
        'model_state_dict': model.state_dict(),
        'model_config': model.config.to_dict()
    }, torch_path)
    
    # Get file sizes
    import os
    ptl_size = os.path.getsize(output_path) / (1024 * 1024)
    pt_size = os.path.getsize(torch_path) / (1024 * 1024)
    
    print("")
    print("=" * 60)
    print("✅ Model conversion successful!")
    print("=" * 60)
    print(f"PyTorch Mobile model: {output_path}")
    print(f"  Size: {ptl_size:.2f} MB")
    print(f"\nPyTorch model: {torch_path}")
    print(f"  Size: {pt_size:.2f} MB")
    print("")
    print("📱 For Android integration:")
    print("  1. Use PyTorch Mobile library instead of TFLite")
    print("  2. Copy models/torch_mobile/*.pt to Android assets")
    print("  3. Update Android app to use PyTorch Mobile")
    print("")
    print("OR")
    print("")
    print("💡 For prototype demo, you can:")
    print("  1. Keep using the backend API (Python) for inference")
    print("  2. Android app sends SMS to backend API")
    print("  3. Backend returns analysis results")
    print("  4. This avoids the TensorFlow compatibility issue!")
    print("")

if __name__ == "__main__":
    try:
        convert_to_pytorch_mobile()
    except Exception as e:
        print(f"❌ Error: {e}")
        print("")
        print("Make sure you've trained the model first:")
        print("  python models/training/model_training.py")
