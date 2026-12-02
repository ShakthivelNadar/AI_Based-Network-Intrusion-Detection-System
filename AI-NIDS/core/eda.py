import pandas as pd
import numpy as np
import glob
import os

def run_eda():
    data_dir = 'data'
    csv_files = glob.glob(os.path.join(data_dir, "*.csv"))
    
    if not csv_files:
        print(f"[!] Error: No CSV files found inside '{data_dir}/'.")
        return

    print(f"[*] Found {len(csv_files)} CSV file(s) in '{data_dir}/'. Starting EDA...")
    
    df_list = []
    for file in csv_files:
        file_name = os.path.basename(file)
        print(f"  -> Loading sample from {file_name} ...")
        try:
            temp_df = pd.read_csv(file, nrows=20000, low_memory=False)
            temp_df.columns = temp_df.columns.str.strip()
            df_list.append(temp_df)
        except Exception as e:
            print(f"  [!] Could not read {file_name}: {e}")

    if not df_list:
        print("[!] No data loaded.")
        return

    df = pd.concat(df_list, ignore_index=True)
    
    print("\n" + "="*50)
    print("           DATASET SUMMARY & OVERVIEW")
    print("="*50)
    print(f"Total Combined Sampled Shape : {df.shape[0]:,} Rows | {df.shape[1]} Columns")
    
    # Auto-detect label column
    target_col = None
    for col in df.columns:
        if col.lower() in ['label', 'target', 'attack']:
            target_col = col
            break

    if target_col:
        print(f"\n[*] Target Label Column Identified: '{target_col}'")
        print("\nClass Distribution Across Combined Dataset:")
        print("-" * 45)
        counts = df[target_col].astype(str).str.strip().value_counts()
        for label, count in counts.items():
            pct = (count / len(df)) * 100
            print(f"  {label:<35} : {count:>8,} ({pct:.2f}%)")
    else:
        print("\n[!] Target Label Column not found.")

    # Missing Value Summary
    missing_count = df.isnull().sum().sum()
    print(f"\n[*] Total Missing / NaN Values Identified : {missing_count:,}")
    
    # Infinite Value Summary
    num_df = df.select_dtypes(include=[np.number])
    inf_count = np.isinf(num_df.values).sum() if not num_df.empty else 0
    print(f"[*] Total Infinite (inf) Values Identified : {inf_count:,}")

    print("\n[✔] EDA completed successfully across all datasets.")

if __name__ == '__main__':
    run_eda()