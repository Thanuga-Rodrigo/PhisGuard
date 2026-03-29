# performance_evaluation.py

import pandas as pd
import numpy as np
from sklearn.metrics import accuracy_score, precision_recall_fscore_support, confusion_matrix
import matplotlib.pyplot as plt
import seaborn as sns
import time

class PerformanceEvaluator:
    def __init__(self, model, test_data):
        self.model = model
        self.test_data = test_data
        self.results = {}
    
    def evaluate_accuracy(self):
        """
        Evaluate model accuracy metrics
        """
        y_true = self.test_data['label'].values
        y_pred = []
        inference_times = []
        
        for text in self.test_data['text']:
            start_time = time.time()
            prediction = self.model.predict(text)
            inference_time = (time.time() - start_time) * 1000  # Convert to ms
            
            y_pred.append(prediction['class'])
            inference_times.append(inference_time)
        
        # Calculate metrics
        accuracy = accuracy_score(y_true, y_pred)
        precision, recall, f1, _ = precision_recall_fscore_support(
            y_true, y_pred, average='binary'
        )
        
        # False positive rate
        cm = confusion_matrix(y_true, y_pred)
        fp_rate = cm[0][1] / (cm[0][0] + cm[0][1]) if cm.shape[0] > 1 else 0
        
        self.results['accuracy'] = accuracy
        self.results['precision'] = precision
        self.results['recall'] = recall
        self.results['f1_score'] = f1
        self.results['false_positive_rate'] = fp_rate
        self.results['avg_inference_time'] = np.mean(inference_times)
        
        print(f"Accuracy: {accuracy:.4f}")
        print(f"Precision: {precision:.4f}")
        print(f"Recall: {recall:.4f}")
        print(f"F1-Score: {f1:.4f}")
        print(f"False Positive Rate: {fp_rate:.4f}")
        print(f"Avg Inference Time: {np.mean(inference_times):.2f}ms")
        
        return self.results
    
    def plot_confusion_matrix(self):
        """
        Plot confusion matrix
        """
        y_true = self.test_data['label'].values
        y_pred = [self.model.predict(text)['class'] for text in self.test_data['text']]
        
        cm = confusion_matrix(y_true, y_pred)
        
        plt.figure(figsize=(8, 6))
        sns.heatmap(cm, annot=True, fmt='d', cmap='Blues')
        plt.title('Confusion Matrix')
        plt.ylabel('True Label')
        plt.xlabel('Predicted Label')
        plt.savefig('evaluation/confusion_matrix.png')
        plt.close()
    
    def evaluate_resource_usage(self):
        """
        Measure memory and battery usage
        """
        # This would be measured on actual device
        # Placeholder for documentation
        print("Resource usage metrics:")
        print("- Memory usage: < 50MB (target)")
        print("- Battery impact: < 5% per 100 detections (target)")
        print("- Model size: Check TFLite model file size")

# Usage
if __name__ == "__main__":
    test_df = pd.read_csv('datasets/processed/test_dataset.csv')
    # evaluator = PerformanceEvaluator(model, test_df)
    # evaluator.evaluate_accuracy()
    # evaluator.plot_confusion_matrix()