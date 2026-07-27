# spam_detector.py
import os
import sys
import math
import joblib
import numpy as np
import re
import nltk
import pandas as pd
import __main__
from nltk.corpus import stopwords
from nltk.stem import WordNetLemmatizer
from sklearn.pipeline import Pipeline
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.base import BaseEstimator, TransformerMixin

# Download required NLTK data
try:
    nltk.data.find('corpora/stopwords')
except LookupError:
    nltk.download('stopwords', quiet=True)

try:
    nltk.data.find('corpora/wordnet')
except LookupError:
    nltk.download('wordnet', quiet=True)

# Paths
_HERE = os.path.dirname(os.path.abspath(__file__))
_ML_DIR = os.path.join(os.path.dirname(_HERE), "ml")
_PIPELINE_PATH = os.path.join(_ML_DIR, "spam_pipeline.joblib")

# Optional override: set SPAM_MODEL_PATH to a .joblib file path
_ENV_MODEL_PATH = os.environ.get("SPAM_MODEL_PATH", "").strip()


def plaintext_body_for_spam(text: str) -> str:
    """
    RSA messenger wraps the body as:
      From: ...
      To: ...
      Message: <body>
    The spam model was trained on SMS bodies only; classifying the full
    envelope dilutes signals (e.g. 'from', 'to') and disagrees with the notebook.
    """
    if not isinstance(text, str) or not text.strip():
        return text if isinstance(text, str) else ""
    m = re.search(r"(?im)^Message:\s*(.*)\Z", text, re.DOTALL)
    if m:
        return m.group(1).strip()
    return text.strip()


# Custom transformer class (must be defined at module level for pickle)
class CleanSeries(BaseEstimator, TransformerMixin):
    """Custom transformer that matches the one used in training."""
    
    def __init__(self):
        self.lemmatizer = WordNetLemmatizer()
        self.stop_words = set(stopwords.words('english'))
    
    def fit(self, X, y=None):
        return self
    
    def transform(self, X, y=None):
        return [self._clean_text(text) for text in X]
    
    def _clean_text(self, text):
        if not isinstance(text, str):
            return ""
        # Convert to lowercase
        text = text.lower()
        # Remove special characters and numbers
        text = re.sub(r'[^a-zA-Z]', ' ', text)
        # Tokenize
        words = text.split()
        # Remove stopwords and lemmatize
        words = [self.lemmatizer.lemmatize(word) for word in words if word not in self.stop_words]
        return ' '.join(words)

# Global function for pickle compatibility (must be at module level for joblib.load)
def clean_series(texts):
    """Clean and preprocess text series (matching training pipeline)."""
    lemmatizer = WordNetLemmatizer()
    stop_words = set(stopwords.words('english'))
    
    cleaned = []
    for text in texts:
        if not isinstance(text, str):
            text = ""
        # Convert to lowercase
        text = text.lower()
        # Remove special characters and numbers
        text = re.sub(r'[^a-zA-Z]', ' ', text)
        # Tokenize
        words = text.split()
        # Remove stopwords and lemmatize
        words = [lemmatizer.lemmatize(word) for word in words if word not in stop_words]
        cleaned.append(' '.join(words))
    return cleaned

# Register with __main__ for pickle compatibility
if hasattr(__main__, '__dict__'):
    __main__.clean_series = clean_series

# Load the spam detection pipeline
_pipeline = None

def _get_pipeline():
    global _pipeline
    if _pipeline is None:
        model_paths = [_PIPELINE_PATH, _ENV_MODEL_PATH]
        model_paths = [p for p in model_paths if p]
        
        for path in model_paths:
            if os.path.exists(path):
                try:
                    _pipeline = joblib.load(path)
                    print(f"Loaded spam model from: {path}")
                    break
                except AttributeError as e:
                    # Pipeline was saved with custom function from notebook
                    print(f"Cannot load {path}: {e}")
                    continue
                except Exception as e:
                    print(f"Error loading {path}: {e}")
                    continue
        else:
            # Create fallback pipeline if no model found (not the same as notebook SVC)
            print("Creating fallback pipeline (train spam_pipeline.joblib in ml/ for notebook parity)...")
            _pipeline = Pipeline([
                ('tfidf', TfidfVectorizer(max_features=5000, ngram_range=(1, 2))),
                ('classifier', LogisticRegression(max_iter=1000, random_state=42))
            ])
            # Train on the dataset
            csv_path = os.path.join(_ML_DIR, "spam_sms.csv")
            if os.path.exists(csv_path):
                try:
                    df = pd.read_csv(csv_path)
                    if 'v1' in df.columns and 'v2' in df.columns:
                        df['spam'] = df['v1'].apply(lambda x: 1 if x == 'spam' else 0)
                        X = df['v2'].fillna('')
                        y = df['spam']
                        _pipeline.fit(X, y)
                        print("Fallback pipeline trained on spam_sms.csv")
                except Exception as train_err:
                    print(f"Could not train fallback: {train_err}")
    return _pipeline

def preprocess_text(text):
    """Preprocess text for spam detection (same as training)."""
    lemmatizer = WordNetLemmatizer()
    stop_words = set(stopwords.words('english'))
    
    # Convert to lowercase
    text = text.lower()
    # Remove special characters and numbers
    text = re.sub(r'[^a-zA-Z]', ' ', text)
    # Tokenize
    words = text.split()
    # Remove stopwords and lemmatize
    words = [lemmatizer.lemmatize(word) for word in words if word not in stop_words]
    return ' '.join(words)


def _spam_probability(pipeline, X):
    """P(spam) using predict_proba when available (e.g. LogisticRegression)."""
    predict_proba = getattr(pipeline, "predict_proba", None)
    if callable(predict_proba):
        return float(predict_proba(X)[0][1])
    # SVC with default probability=False only exposes decision_function
    decision_function = getattr(pipeline, "decision_function", None)
    if not callable(decision_function):
        return 0.5
    arr = np.asarray(decision_function(X), dtype=float)
    arr = np.squeeze(arr)
    if arr.ndim == 0:
        d = float(arr)
    elif arr.ndim == 1 and arr.size == 1:
        d = float(arr[0])
    elif arr.ndim == 1 and arr.size >= 2:
        d = float(arr[1] - arr[0])
    elif arr.ndim == 2 and arr.shape[1] >= 2:
        d = float(arr[0, 1] - arr[0, 0])
    else:
        d = 0.0
    d = max(-50.0, min(50.0, d))
    return 1.0 / (1.0 + math.exp(-d))


def detect_spam(message):
    """
    Detect if a message is spam.
    
    Args:
        message: The decrypted message text to check
        
    Returns:
        dict: {
            'is_spam': bool,
            'confidence': float (probability of being spam),
            'message': str (warning message)
        }
    """
    try:
        pipeline = _get_pipeline()
        body = plaintext_body_for_spam(message)
        # Pass raw SMS body only (not From:/To:/Message: envelope). The saved joblib
        # pipeline runs the same cleaning as training (FunctionTransformer(clean_series)).
        X = [body]
        prediction = pipeline.predict(X)[0]
        spam_probability = _spam_probability(pipeline, X)

        # spam = 1, ham = 0
        is_spam = bool(prediction)
        
        if is_spam:
            return {
                'is_spam': True,
                'confidence': spam_probability,
                'message': f'⚠️ WARNING: This message may be SPAM (confidence: {spam_probability:.1%})'
            }
        else:
            return {
                'is_spam': False,
                'confidence': 1 - spam_probability,
                'message': f'✓ Message is legitimate (spam confidence: {spam_probability:.1%})'
            }
            
    except FileNotFoundError as e:
        return {
            'is_spam': False,
            'confidence': 0.0,
            'message': f'Spam detection unavailable: {str(e)}'
        }
    except Exception as e:
        return {
            'is_spam': False,
            'confidence': 0.0,
            'message': f'Spam detection error: {str(e)}'
        }

def is_spam_message(message):
    """Quick check if message is spam (returns boolean)."""
    result = detect_spam(message)
    return result['is_spam']