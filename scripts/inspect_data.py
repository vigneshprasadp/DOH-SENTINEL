import pandas as pd
import os

RAW_DIR = "data/raw"

for file in os.listdir(RAW_DIR):
    if file.endswith(".csv"):
        path = os.path.join(RAW_DIR, file)
        df = pd.read_csv(path, nrows=5)
        print(f"\n📄 {file}")
        print(f"   Shape: {df.shape}")
        print(f"   Columns: {list(df.columns)[:10]} ...")  # first 10
        print(f"   Label column? 'DoH' exists: {'DoH' in df.columns}")
        print(f"   Unique labels in 'DoH': {df['DoH'].unique() if 'DoH' in df.columns else 'N/A'}")