import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler, LabelEncoder

class NIDSDataPreparer:
    def __init__(self):
        self.scaler = StandardScaler()
        self.label_encoder = LabelEncoder()

    def clean_and_prepare(self, df, target_col='Label'):
        df = df.copy()
        
        # 1. Normalize target column name
        actual_target = None
        for col in df.columns:
            if col.strip().lower() in ['label', 'target', 'attack']:
                actual_target = col
                break
        
        if not actual_target:
            raise ValueError("Target column 'Label' not found in dataset.")
            
        # 2. Separate Target Series and clean labels
        y_raw = df[actual_target].astype(str).str.strip()
        df = df.drop(columns=[actual_target])

        # Convert multi-class labels into binary target (0 = Normal/BENIGN, 1 = Attack)
        y_binary = y_raw.apply(lambda x: 0 if x.upper() in ['BENIGN', 'NORMAL'] else 1).values

        # 3. Drop non-numeric / metadata columns that break scaling
        cols_to_drop = []
        for col in df.columns:
            col_lower = col.strip().lower()
            if any(k in col_lower for k in ['ip', 'timestamp', 'date', 'time', 'id', 'flow id']):
                cols_to_drop.append(col)
        
        df = df.drop(columns=cols_to_drop, errors='ignore')

        # 4. Convert all feature columns to numeric
        for col in df.columns:
            df[col] = pd.to_numeric(df[col], errors='coerce')

        # 5. Handle Infinity and NaN values safely without deleting all rows
        df = df.replace([np.inf, -np.inf], np.nan)
        df = df.fillna(df.median(numeric_only=True)).fillna(0)

        # 6. Attach clean target column back
        df['target_binary'] = y_binary

        # Drop any remaining zero-variance (constant) columns
        df = df.loc[:, df.nunique() > 1]

        print(f"[*] Cleaned dataset ready with {len(df)} valid samples across {df.shape[1]-1} features.")
        return df

    def split_and_scale(self, df_clean, target_col='target_binary'):
        if 'target_binary' in df_clean.columns:
            target_col = 'target_binary'

        X = df_clean.drop(columns=[target_col])
        y = df_clean[target_col].values

        if len(X) == 0:
            raise ValueError("Data cleaning resulted in 0 samples. Check feature conversion.")

        # Train / Validation / Test Split (70% Train, 15% Val, 15% Test)
        X_train, X_temp, y_train, y_temp = train_test_split(
            X, y, test_size=0.30, random_state=42, stratify=y
        )
        X_val, X_test, y_val, y_test = train_test_split(
            X_temp, y_temp, test_size=0.50, random_state=42, stratify=y_temp
        )

        # Scale features
        X_train_scaled = self.scaler.fit_transform(X_train)
        X_val_scaled = self.scaler.transform(X_val)
        X_test_scaled = self.scaler.transform(X_test)

        # Save fitted scaler for main_gui.py and live_sniffer.py
        import joblib
        import os
        os.makedirs('models', exist_ok=True)
        joblib.dump(self.scaler, 'models/scaler.pkl')

        return X_train_scaled, X_val_scaled, X_test_scaled, y_train, y_val, y_test