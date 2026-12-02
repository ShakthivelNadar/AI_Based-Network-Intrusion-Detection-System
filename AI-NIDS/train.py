import pandas as pd
import numpy as np
import glob
import os
import joblib
from core.data_prep import NIDSDataPreparer
from core.ml_engine import NIDSModelTrainer

def run_pipeline():
    data_dir = 'data'
    csv_files = glob.glob(os.path.join(data_dir, "*.csv"))
    
    if not csv_files:
        print(f"[!] Error: No CSV files found inside '{data_dir}/'.")
        return

    print(f"[*] Found {len(csv_files)} CSV file(s) in '{data_dir}/'. Processing safely with row sampling...")
    
    df_list = []
    for file in csv_files:
        file_name = os.path.basename(file)
        print(f"  -> Sampling 20,000 rows from {file_name} ...")
        try:
            # Read 20k rows per file to prevent memory crash
            temp_df = pd.read_csv(file, nrows=20000, low_memory=False)
            
            # Clean column whitespace
            temp_df.columns = temp_df.columns.str.strip()
            df_list.append(temp_df)
        except Exception as e:
            print(f"  [!] Error reading {file_name}: {e}")

    if not df_list:
        print("[!] Error: Failed to load any CSV data.")
        return

    # Combine all CSV samples into a unified dataset
    df = pd.concat(df_list, ignore_index=True)
    print(f"[*] Total merged sampled dataset shape: {df.shape}")
    
    # Auto-detect target label column across CIC-IDS dataset variations
    target_column = None
    for col in df.columns:
        if col.lower() in ['label', 'target', 'attack']:
            target_column = col
            break

    if not target_column:
        print("[!] Error: Could not locate 'Label' column across CSV files.")
        return

    print("[*] Running Module 1: Cleaning, Encoding & Leakage-Free Splitting...")
    preparer = NIDSDataPreparer()
    df_clean = preparer.clean_and_prepare(df, target_col=target_column)
    X_train, X_val, X_test, y_train, y_val, y_test = preparer.split_and_scale(df_clean, target_col=target_column)
    
    print("[*] Running Module 3: Training Machine Learning Engines...")
    trainer = NIDSModelTrainer()
    trainer.train_all(X_train, y_train)
    
    print("[*] Evaluating Trained Models on Test Set...")
    metrics = trainer.evaluate(X_test, y_test)
    for model_name, res in metrics.items():
        print(f"  -> Model: {model_name:<20} | Accuracy: {res['accuracy']:.4f} | False Positive Rate: {res['false_positive_rate']:.4f}")

    print("\n[✔] Model training complete across all CSV datasets! Saved to 'models/'.")

if __name__ == '__main__':
    run_pipeline()