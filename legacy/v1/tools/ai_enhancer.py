import numpy as np
import pickle
import os
from collections import Counter

class LNKAIEnhancer:
    """Model-assisted review of extracted LNK metadata."""
    
    def __init__(self, model_path=None):
        # Initialize the model and feature extractor.
        self.model_path = model_path
        self.anomaly_detector = self._load_or_init_model()
        self.feature_extractor = LNKFeatureExtractor()
        self.feedback_store = {}
        
    def _load_or_init_model(self):
        """Load a pretrained model or initialize the default model."""
        if self.model_path and os.path.exists(self.model_path):
            try:
                with open(self.model_path, 'rb') as f:
                    return pickle.load(f)
            except:
                # Fall back to the default model if loading fails.
                pass
        # The default model uses simple statistical anomaly checks.
        return SimpleAnomalyDetector()
    
    def validate_extracted_data(self, lnk_path, extracted_data):
        """Check the plausibility of extracted data."""
        # Extract features.
        features = self.feature_extractor.extract_features(lnk_path, extracted_data)
        
        # Detect anomalies with the model.
        is_anomalous, confidence, reasons = self.anomaly_detector.detect(features)
        
        if is_anomalous:
            # Attempt to repair anomalous data.
            fixed_data = self._attempt_repair(extracted_data, reasons)
            return fixed_data, True, reasons
        
        return extracted_data, False, []
    
    def _attempt_repair(self, data, issues):
        """Attempt to repair the reported issues."""
        fixed_data = data.copy()
        
        # Select a repair strategy for each issue type.
        for issue_type, details in issues:
            if issue_type == "string_encoding":
                # Retry string decoding with alternative encodings.
                if 'description' in fixed_data and isinstance(fixed_data['description'], bytes):
                    try:
                        # Try common encodings.
                        for encoding in ['utf-8', 'cp1252', 'cp936']:
                            try:
                                fixed_data['description'] = fixed_data['description'].decode(encoding)
                                break
                            except UnicodeDecodeError:
                                continue
                    except:
                        pass
            elif issue_type == "timestamp_anomaly":
                # Repair timestamp anomalies.
                from datetime import datetime
                if 'header' in fixed_data:
                    for ts_field in ['CreationTime', 'ModifiedTime', 'AccessTime']:
                        if ts_field in fixed_data['header'] and fixed_data['header'][ts_field] in ['Invalid', '0000-00-00']:
                            fixed_data['header'][ts_field] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        
        return fixed_data
    
    def learn_from_feedback(self, lnk_path, original_data, corrected_data):
        """Record user feedback for model updates."""
        # Store the feedback data.
        self.feedback_store[lnk_path] = {
            'original': original_data,
            'corrected': corrected_data
        }
        
        # Trigger the model update hook after accumulating feedback.
        if len(self.feedback_store) > 10:
            self._update_model()
    
    def _update_model(self):
        """Model update hook for recorded feedback."""
        # Retraining is not implemented in this legacy hook.
        pass

class LNKFeatureExtractor:
    """Extract LNK metadata features for anomaly detection."""
    
    def extract_features(self, lnk_path, extracted_data):
        """Derive features from the extracted data."""
        features = {
            'path_length': len(lnk_path) if lnk_path else 0,
            'has_header': 'header' in extracted_data,
            'has_id_list': 'shell_item_id_list' in extracted_data,
            'has_link_info': 'link_info' in extracted_data,
            'string_fields_count': 0,
            'potential_encoding_issues': 0,
            'timestamp_anomalies': 0
        }
        
        # Inspect string fields.
        string_fields = ['description', 'relative_path', 'work_dir', 'arguments', 'icon']
        for field in string_fields:
            if field in extracted_data:
                features['string_fields_count'] += 1
                # Identify potential encoding issues.
                value = extracted_data[field]
                if isinstance(value, bytes) or (isinstance(value, str) and len(value) > 1000):
                    features['potential_encoding_issues'] += 1
        
        # Check for timestamp anomalies.
        if 'header' in extracted_data:
            header = extracted_data['header']
            for ts_field in ['CreationTime', 'ModifiedTime', 'AccessTime']:
                if ts_field in header:
                    ts = header[ts_field]
                    if ts in ['Invalid', '0000-00-00'] or (isinstance(ts, str) and len(ts) < 10):
                        features['timestamp_anomalies'] += 1
        
        return features

class SimpleAnomalyDetector:
    """Simple metadata anomaly detector."""
    
    def detect(self, features):
        """Check the features for anomalies."""
        reasons = []
        confidence = 0.0
        
        # Apply the detection rules.
        if features['potential_encoding_issues'] > 2:
            reasons.append(("string_encoding", "Multiple string encoding issues detected"))
            confidence += 0.3
        
        if features['timestamp_anomalies'] > 1:
            reasons.append(("timestamp_anomaly", "Multiple timestamp anomalies"))
            confidence += 0.3
        
        # Check for an ID list without other target information.
        if features['has_id_list'] and not features['has_link_info'] and features['string_fields_count'] == 0:
            reasons.append(("structure_anomaly", "Unexpected structure: ID list present but no link info or string data"))
            confidence += 0.4
        
        is_anomalous = confidence > 0.5
        return is_anomalous, confidence, reasons
