#!/usr/bin/env python3
"""
Train multiple ML models for DoH tunnel detection on real imbalanced dataset.
Handles class imbalance via class weights / sampling.
"""

import pandas as pd
import numpy as np
import joblib
import os
import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (accuracy_score, precision_score, recall_score, 
                             f1_score, roc_auc_score, confusion_matrix, 
                             classification_report)
import xgboost as xgb
import lightgbm as lgb
import tensorflow as tf
from tensorflow import keras
from tensorflow.keras import layers
import shap
import warnings
warnings.filterwarnings('ignore')

# Paths
PROCESSED_DIR = "data/processed"
MODEL_DIR = "backend/models/saved_models"
os.makedirs(MODEL_DIR, exist_ok=True)

# ------------------------------
# 1. Load processed data
# ------------------------------
print("📂 Loading processed data...")
X_train = pd.read_csv(os.path.join(PROCESSED_DIR, "X_train.csv"))
X_test = pd.read_csv(os.path.join(PROCESSED_DIR, "X_test.csv"))
y_train = pd.read_csv(os.path.join(PROCESSED_DIR, "y_train.csv")).values.ravel()
y_test = pd.read_csv(os.path.join(PROCESSED_DIR, "y_test.csv")).values.ravel()

print(f"Train shape: {X_train.shape}, Test shape: {X_test.shape}")
print(f"Train label distribution: Benign={(y_train==0).sum()}, Malicious={(y_train==1).sum()}")
print(f"Test label distribution: Benign={(y_test==0).sum()}, Malicious={(y_test==1).sum()}")

# ------------------------------
# 2. Scale features
# ------------------------------
scaler = StandardScaler()
X_train_scaled = scaler.fit_transform(X_train)
X_test_scaled = scaler.transform(X_test)
joblib.dump(scaler, os.path.join(MODEL_DIR, "scaler.pkl"))

# Save feature names for later
feature_names = X_train.columns.tolist()
joblib.dump(feature_names, os.path.join(MODEL_DIR, "feature_names.pkl"))

# ------------------------------
# 3. Define models with class imbalance handling
# ------------------------------
# Compute scale_pos_weight for XGBoost/LightGBM
scale_pos_weight = (y_train == 0).sum() / (y_train == 1).sum()
print(f"\nScale pos weight (neg/pos ratio): {scale_pos_weight:.2f}")

models = {
    'Random Forest': RandomForestClassifier(
        n_estimators=100,
        class_weight='balanced',
        random_state=42,
        n_jobs=-1
    ),
    'XGBoost': xgb.XGBClassifier(
        n_estimators=100,
        scale_pos_weight=scale_pos_weight,
        random_state=42,
        eval_metric='logloss',
        use_label_encoder=False
    ),
    'LightGBM': lgb.LGBMClassifier(
        n_estimators=100,
        class_weight='balanced',
        random_state=42,
        verbose=-1
    )
}

# Neural Network with class weights
def create_nn(input_dim, class_weight_ratio):
    model = keras.Sequential([
        layers.Dense(128, activation='relu', input_shape=(input_dim,)),
        layers.Dropout(0.3),
        layers.Dense(64, activation='relu'),
        layers.Dropout(0.2),
        layers.Dense(32, activation='relu'),
        layers.Dense(1, activation='sigmoid')
    ])
    model.compile(optimizer='adam', loss='binary_crossentropy', metrics=['accuracy'])
    return model

# Compute class weight for NN: weight for class 1 = total_neg / total_pos
class_weight_nn = {0: 1.0, 1: scale_pos_weight}

# ------------------------------
# 4. Train and evaluate
# ------------------------------
results = []
trained_models = {}

# Train tree-based models
for name, model in models.items():
    print(f"\n🚀 Training {name}...")
    model.fit(X_train_scaled, y_train)
    y_pred = model.predict(X_test_scaled)
    y_proba = model.predict_proba(X_test_scaled)[:, 1]
    
    acc = accuracy_score(y_test, y_pred)
    prec = precision_score(y_test, y_pred)
    rec = recall_score(y_test, y_pred)
    f1 = f1_score(y_test, y_pred)
    auc = roc_auc_score(y_test, y_proba)
    
    results.append({
        'Model': name,
        'Accuracy': acc,
        'Precision': prec,
        'Recall': rec,
        'F1-Score': f1,
        'AUC-ROC': auc
    })
    trained_models[name] = model
    print(f"   Accuracy: {acc:.4f}, Precision: {prec:.4f}, Recall: {rec:.4f}, F1: {f1:.4f}, AUC: {auc:.4f}")

# Train Neural Network
print("\n🚀 Training Neural Network...")
nn_model = create_nn(X_train_scaled.shape[1], scale_pos_weight)
nn_model.fit(X_train_scaled, y_train, epochs=20, batch_size=256, 
             class_weight=class_weight_nn, validation_split=0.1, verbose=0)
y_proba_nn = nn_model.predict(X_test_scaled, verbose=0).flatten()
y_pred_nn = (y_proba_nn >= 0.5).astype(int)

acc = accuracy_score(y_test, y_pred_nn)
prec = precision_score(y_test, y_pred_nn)
rec = recall_score(y_test, y_pred_nn)
f1 = f1_score(y_test, y_pred_nn)
auc = roc_auc_score(y_test, y_proba_nn)

results.append({
    'Model': 'Neural Network',
    'Accuracy': acc,
    'Precision': prec,
    'Recall': rec,
    'F1-Score': f1,
    'AUC-ROC': auc
})
trained_models['Neural Network'] = nn_model
print(f"   Accuracy: {acc:.4f}, Precision: {prec:.4f}, Recall: {rec:.4f}, F1: {f1:.4f}, AUC: {auc:.4f}")

# ------------------------------
# 5. Save models
# ------------------------------
print("\n💾 Saving models...")
joblib.dump(trained_models['Random Forest'], os.path.join(MODEL_DIR, "random_forest.pkl"))
joblib.dump(trained_models['XGBoost'], os.path.join(MODEL_DIR, "xgboost.pkl"))
joblib.dump(trained_models['LightGBM'], os.path.join(MODEL_DIR, "lightgbm.pkl"))
nn_model.save(os.path.join(MODEL_DIR, "nn_model.h5"))

# ------------------------------
# 6. Results summary
# ------------------------------
results_df = pd.DataFrame(results)
print("\n" + "="*70)
print("📊 FINAL MODEL PERFORMANCE COMPARISON (Imbalanced Data)")
print("="*70)
print(results_df.to_string(index=False))
results_df.to_csv(os.path.join(MODEL_DIR, "model_comparison.csv"), index=False)

# Plot comparison
plt.figure(figsize=(12, 6))
metrics = ['Precision', 'Recall', 'F1-Score', 'AUC-ROC']  # Accuracy is misleading for imbalanced
x = np.arange(len(results_df['Model']))
width = 0.2
for i, metric in enumerate(metrics):
    plt.bar(x + i*width, results_df[metric], width, label=metric)
plt.xlabel('Model')
plt.ylabel('Score')
plt.title('Model Performance on Imbalanced DoH Dataset', fontsize=14)
plt.xticks(x + width*1.5, results_df['Model'], rotation=15)
plt.legend(loc='lower right')
plt.ylim(0, 1.05)
plt.tight_layout()
plt.savefig(os.path.join(MODEL_DIR, "model_comparison.png"))
print(f"📈 Comparison plot saved to {MODEL_DIR}/model_comparison.png")

# ------------------------------
# 7. SHAP on a subset (Random Forest)
# ------------------------------
print("\n🔍 Computing SHAP explanations (using 5000 random samples)...")
sample_idx = np.random.choice(X_train_scaled.shape[0], size=5000, replace=False)
X_sample = X_train_scaled[sample_idx]
rf_model = trained_models['Random Forest']
explainer = shap.TreeExplainer(rf_model)
shap_values = explainer.shap_values(X_sample)
# For binary classification, shap_values is list of two arrays; take class 1
shap_values_class1 = shap_values[1]

plt.figure(figsize=(12, 8))
shap.summary_plot(shap_values_class1, X_sample, feature_names=feature_names, show=False)
plt.tight_layout()
plt.savefig(os.path.join(MODEL_DIR, "shap_global_importance.png"), bbox_inches='tight')
print(f"   SHAP plot saved to {MODEL_DIR}/shap_global_importance.png")

# Save SHAP explainer
joblib.dump(explainer, os.path.join(MODEL_DIR, "shap_explainer.pkl"))
joblib.dump(feature_names, os.path.join(MODEL_DIR, "feature_names.pkl"))

# Also save a small sample of scaler-transformed data for SHAP reference
np.save(os.path.join(MODEL_DIR, "shap_reference_sample.npy"), X_sample)

print("\n✅ All models and artifacts saved successfully!")
print(f"   Location: {MODEL_DIR}")