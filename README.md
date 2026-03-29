# PhishGuard - SMS Phishing Detection Application

A machine learning-powered Android application that detects phishing attempts in SMS messages using MobileBERT and provides explainable AI feedback to users.

## Project Structure

```
PhisGuard/
├── android_app/          # Android application
├── backend/              # Backend services (API & ML)
├── models/              # ML model training & conversion
├── datasets/            # Training data
├── evaluation/          # Performance tests & user studies
└── phishguard_env/      # Python virtual environment
```

## Prerequisites

### For Python/Backend Development:
- Python 3.14 (already configured in phishguard_env)
- pip (Python package manager)
- Git

### For Android Development:
- Android Studio (Arctic Fox or later)
- JDK 11 or higher
- Android SDK (API Level 24-35)
- Gradle 8.x

## Setup Instructions

### 1. Backend Setup (Python Environment)

#### Activate Virtual Environment:
```bash
cd /Users/thanugarodrigo/Documents/IIT/PhisGuard
source phishguard_env/bin/activate
```

#### Install Required Dependencies:
The project currently uses these packages but needs a requirements.txt file. Install:
```bash
pip install torch torchvision torchaudio
pip install transformers
pip install tensorflow
pip install pandas scikit-learn
pip install requests
pip install flask  # For API server (if implementing REST API)
pip install matplotlib seaborn  # For visualization
```

### 2. Dataset Preparation

#### Download Datasets:
```bash
# Activate environment first
source phishguard_env/bin/activate

# Run dataset acquisition
python models/training/dataset_acquisition.py
```

**Note:** You need to manually download datasets and place them in `datasets/raw/`:
- SMS Spam Collection from UCI ML Repository
- Additional phishing datasets from literature

### 3. Model Training

#### Step-by-step Training Process:
```bash
# 1. Preprocess data
python models/training/preprocessing.py

# 2. Train MobileBERT model
python models/training/model_training.py

# 3. Convert to TFLite for Android
python models/conversion/model_conversion.py
```

This will create:
- `models/saved_models/mobilebert_phishing/` - Trained PyTorch model
- `models/tflite/phishing_detector.tflite` - Android-ready model

### 4. Android App Setup

#### Open in Android Studio:
1. Launch Android Studio
2. Open project: `PhisGuard/android_app/`
3. Let Gradle sync
4. Wait for dependencies to download

#### Copy TFLite Model to Android:
```bash
# After model training is complete
mkdir -p android_app/app/src/main/assets
cp models/tflite/phishing_detector.tflite android_app/app/src/main/assets/
```

#### Build and Run:
1. Connect Android device or start emulator (API 24+)
2. Click "Run" in Android Studio
3. Grant SMS permissions when prompted

## Current Issues & Fixes Needed

### 🔴 Critical Issues:

1. **Missing requirements.txt**
   - Action: Create requirements file with all dependencies
   
2. **Missing Dataset Files**
   - Action: Need to acquire and place datasets in `datasets/raw/`
   - Required: SMS Spam Collection, Phishing SMS datasets

3. **API Integration Missing**
   - Location: `backend/api_intergration/` is empty
   - Action: Need to implement Flask/FastAPI server for VirusTotal integration
   
4. **TFLite Model Not Generated**
   - Action: Must run training pipeline before Android app can work
   
5. **Package Name Inconsistency**
   - Android code uses `com.phishguard.app.*` but gradle uses `com.app.phishguard`
   - Action: Need to unify package naming

### ⚠️ Important Missing Components:

6. **Backend API Server**
   - Need Flask/FastAPI server for:
     - URL verification via VirusTotal
     - Model inference endpoint
     - Real-time threat database

7. **Android Permissions**
   - Need to verify AndroidManifest.xml has:
     - RECEIVE_SMS
     - READ_SMS
     - INTERNET
     - POST_NOTIFICATIONS

8. **Testing Infrastructure**
   - Unit tests need datasets
   - Integration tests need backend API

9. **Configuration Files**
   - Missing `.env` for API keys (VirusTotal)
   - Missing Android signing config for release

10. **Model Preprocessing**
    - `preprocessing.py` has standalone code at bottom that won't run
    - Need proper main execution block

## Quick Start (Recommended Order)

### Phase 1: Backend Setup (Do This First)
```bash
# 1. Create requirements.txt
cd PhisGuard
cat > requirements.txt << EOF
torch>=2.0.0
transformers>=4.30.0
tensorflow>=2.13.0
pandas>=2.0.0
scikit-learn>=1.3.0
numpy>=1.24.0
requests>=2.31.0
flask>=2.3.0
flask-cors>=4.0.0
python-dotenv>=1.0.0
matplotlib>=3.7.0
seaborn>=0.12.0
EOF

# 2. Install dependencies
source phishguard_env/bin/activate
pip install -r requirements.txt

# 3. Download sample dataset (for testing)
# You'll need to manually download UCI SMS Spam Collection
# Place it in: datasets/raw/sms_spam.csv
```

### Phase 2: Model Training
```bash
# Once you have datasets in datasets/raw/
python models/training/dataset_acquisition.py
python models/training/preprocessing.py
python models/training/model_training.py
python models/conversion/model_conversion.py
```

### Phase 3: Android App
```bash
# Copy model to Android assets
mkdir -p android_app/app/src/main/assets
cp models/tflite/phishing_detector.tflite android_app/app/src/main/assets/

# Open android_app/ in Android Studio
# Build and run on device/emulator
```

## Testing

### Test ML Model:
```bash
python evaluation/performance_tests/performance_evaluation.py
```

### Test Android App:
```bash
cd android_app
./gradlew test           # Unit tests
./gradlew connectedTest  # Instrumented tests
```

## API Keys Required

Create `.env` file in project root:
```env
VIRUSTOTAL_API_KEY=your_key_here
```

Get API key from: https://www.virustotal.com/gui/join-us

## Next Steps for Development

1. ✅ Fix package inconsistencies in Android code
2. ✅ Implement backend API server (`backend/api_intergration/`)
3. ✅ Create proper dataset pipeline
4. ✅ Add comprehensive error handling
5. ✅ Implement user feedback loop
6. ✅ Add logging and monitoring
7. ✅ Create user documentation
8. ✅ Implement CI/CD pipeline

## Common Errors & Solutions

### "No module named 'transformers'"
```bash
source phishguard_env/bin/activate
pip install transformers
```

### "TFLite model not found"
- Run the complete training pipeline first
- Ensure model_conversion.py completes successfully

### "RECEIVE_SMS permission denied"
- Go to Android Settings > Apps > PhishGuard > Permissions
- Enable SMS permissions

### Android build fails
- Check Java version: `java -version` (should be 11+)
- Sync Gradle files in Android Studio
- Clean and rebuild: `./gradlew clean build`

## License
[Add your license here]

## Contributors
Thanuga Rodrigo - W1998866

## Support
For issues and questions, create an issue in the repository.
