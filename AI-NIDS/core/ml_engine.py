import numpy as np
import pandas as pd
import os
import joblib
from sklearn.linear_model import LogisticRegression
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix

class NIDSModelTrainer:
    def __init__(self):
        self.models = {}
        self.trained_models = {}

    def train_all(self, X_train, y_train):
        os.makedirs('models', exist_ok=True)

        print("[*] Training Logistic Regression ...")
        lr = LogisticRegression(max_iter=1000, random_state=42)
        lr.fit(X_train, y_train)
        self.trained_models['Logistic Regression'] = lr

        print("[*] Training Decision Tree ...")
        dt = DecisionTreeClassifier(random_state=42)
        dt.fit(X_train, y_train)
        self.trained_models['Decision Tree'] = dt

        print("[*] Training Random Forest ...")
        rf = RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1)
        rf.fit(X_train, y_train)
        self.trained_models['Random Forest'] = rf
        joblib.dump(rf, 'models/random_forest.pkl')

        print("[*] Training Isolation Forest (Unsupervised Anomaly Detection) ...")
        iso = IsolationForest(contamination=0.1, random_state=42, n_jobs=-1)
        iso.fit(X_train)
        self.trained_models['Isolation Forest'] = iso
        joblib.dump(iso, 'models/isolation_forest.pkl')

    def evaluate(self, X_test, y_test):
        results = {}
        for name, model in self.trained_models.items():
            if name == 'Isolation Forest':
                # Convert Isolation Forest output (-1 = anomaly, 1 = normal) to binary (1 = anomaly, 0 = normal)
                preds_raw = model.predict(X_test)
                preds = np.where(preds_raw == -1, 1, 0)
            else:
                preds = model.predict(X_test)

            acc = accuracy_score(y_test, preds)
            prec = precision_score(y_test, preds, zero_division=0)
            rec = recall_score(y_test, preds, zero_division=0)
            f1 = f1_score(y_test, preds, zero_division=0)
            
            tn, fp, fn, tp = confusion_matrix(y_test, preds, labels=[0, 1]).ravel()
            fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0

            results[name] = {
                'accuracy': acc,
                'precision': prec,
                'recall': rec,
                'f1_score': f1,
                'false_positive_rate': fpr
            }

        return results