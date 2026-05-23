import pandas as pd
import numpy as np
import os
from sklearn.model_selection import train_test_split

RAW_DIR = "data/raw"
PROCESSED_DIR = "data/processed"

def load_and_merge_datasets():
    """Load chrome, firefox, malicious CSVs and create label column."""
    dfs = []
    
    # Chrome (benign)
    chrome = pd.read_csv(os.path.join(RAW_DIR, "chrome.csv"))
    chrome['label'] = 0
    dfs.append(chrome)
    
    # Firefox (benign – drop any rows that might have DoH=True if present)
    firefox = pd.read_csv(os.path.join(RAW_DIR, "firefox.csv"))
    if 'DoH' in firefox.columns:
        firefox = firefox[firefox['DoH'] == False]  # keep only False
    firefox['label'] = 0
    dfs.append(firefox)
    
    # Malicious (malicious)
    malicious = pd.read_csv(os.path.join(RAW_DIR, "malicious.csv"))
    malicious['label'] = 1
    dfs.append(malicious)
    
    df = pd.concat(dfs, ignore_index=True)
    print(f"✅ Merged dataset: {df.shape[0]} rows, {df.shape[1]} columns")
    print(f"   Label distribution:\n{df['label'].value_counts()}")
    
    return df

def add_derived_features(df):
    """Create additional cybersecurity features from existing columns."""
    # Feature 1: Entropy of packet lengths (if we have multiple PacketLen columns)
    packet_len_cols = [c for c in df.columns if 'PacketLen' in c]
    if packet_len_cols:
        # Calculate entropy per row across packet lengths
        def entropy(series):
            prob = series.value_counts(normalize=True)
            return -np.sum(prob * np.log2(prob))
        df['packet_len_entropy'] = df[packet_len_cols].apply(entropy, axis=1)
    
    # Feature 2: Timing jitter (std of PacketTim columns)
    packet_tim_cols = [c for c in df.columns if 'PacketTim' in c]
    if packet_tim_cols:
        df['timing_jitter'] = df[packet_tim_cols].std(axis=1)
    
    # Feature 3: Bytes per second (if Duration and FlowBytesSent exist)
    if 'Duration' in df.columns and 'FlowBytesSent' in df.columns:
        df['bytes_per_sec'] = df['FlowBytesSent'] / (df['Duration'] + 1e-6)
    
    # Feature 4: Ratio of sent to received bytes
    if 'FlowBytesSent' in df.columns and 'FlowBytesReceived' in df.columns:
        df['sent_recv_ratio'] = df['FlowBytesSent'] / (df['FlowBytesReceived'] + 1e-6)
    
    # Feature 5: Packet size variation (coefficient of variation)
    if packet_len_cols:
        df['packet_len_cv'] = df[packet_len_cols].std(axis=1) / (df[packet_len_cols].mean(axis=1) + 1e-6)
    
    # Feature 6: Number of unique packet sizes
    if packet_len_cols:
        df['unique_pkt_sizes'] = df[packet_len_cols].nunique(axis=1)
    
    # Drop original raw columns that are not useful (IPs, ports, timestamps)
    cols_to_drop = ['SourceIP', 'DestinationIP', 'TimeStamp', 'DoH']  # keep if needed
    cols_to_drop = [c for c in cols_to_drop if c in df.columns]
    df = df.drop(columns=cols_to_drop)
    
    # Fill NaN values (from division by zero etc.)
    df = df.fillna(0)
    
    print(f"✅ Derived features added. New shape: {df.shape}")
    return df

def prepare_dataset(save_processed=True):
    """Full pipeline: load, engineer, split, save."""
    df = load_and_merge_datasets()
    df = add_derived_features(df)
    
    # Separate features and label
    X = df.drop('label', axis=1)
    y = df['label']
    
    # Train/test split
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
    
    if save_processed:
        os.makedirs(PROCESSED_DIR, exist_ok=True)
        df.to_csv(os.path.join(PROCESSED_DIR, "doh_dataset.csv"), index=False)
        X_train.to_csv(os.path.join(PROCESSED_DIR, "X_train.csv"), index=False)
        X_test.to_csv(os.path.join(PROCESSED_DIR, "X_test.csv"), index=False)
        y_train.to_csv(os.path.join(PROCESSED_DIR, "y_train.csv"), index=False)
        y_test.to_csv(os.path.join(PROCESSED_DIR, "y_test.csv"), index=False)
        print(f"✅ Processed data saved to {PROCESSED_DIR}")
    
    return X_train, X_test, y_train, y_test

if __name__ == "__main__":
    X_train, X_test, y_train, y_test = prepare_dataset()
    print("Training set size:", X_train.shape)
    print("Test set size:", X_test.shape)