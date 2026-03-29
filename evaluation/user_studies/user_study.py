# user_study.py

import pandas as pd
from datetime import datetime

class UserStudy:
    def __init__(self):
        self.participants = []
        self.responses = []
    
    def create_survey(self):
        """
        Create user study survey for explainability evaluation
        """
        survey_questions = {
            'demographic': [
                'Age group',
                'Technical background (1-5 scale)',
                'Frequency of SMS phishing encounters'
            ],
            'comprehension': [
                'Rate clarity of explanation (1-5)',
                'Did you understand why the message was flagged?',
                'Rate helpfulness of threat indicators (1-5)'
            ],
            'usability': [
                'Alert notification intrusiveness (1-5)',
                'Would you trust the system alerts?',
                'Likelihood to follow recommendations (1-5)'
            ],
            'comparison': [
                'Preference: Explanation vs Binary Alert',
                'Trust level with explanation vs without'
            ]
        }
        
        return survey_questions
    
    def collect_responses(self, participant_id, responses):
        """
        Collect and store user study responses
        """
        self.responses.append({
            'participant_id': participant_id,
            'timestamp': datetime.now(),
            'responses': responses
        })
    
    def analyze_results(self):
        """
        Analyze user study results
        """
        df = pd.DataFrame(self.responses)
        
        # Calculate average comprehension score
        comprehension_scores = [r['responses']['comprehension']['clarity'] 
                              for r in self.responses]
        avg_comprehension = sum(comprehension_scores) / len(comprehension_scores)
        
        print(f"Average Comprehension Score: {avg_comprehension:.2f}/5")
        print(f"Target: ≥4.0/5")
        
        # Statistical analysis
        # Export results for thesis
        df.to_csv('evaluation/user_study_results.csv', index=False)
        
        return avg_comprehension

# User study protocol
user_study_protocol = """
User Study Protocol for PhishGuard Explainability Evaluation

Participants: 20-30 diverse users (age 18-65, mixed technical backgrounds)

Study Design:
1. Pre-study questionnaire (demographics, phishing awareness)
2. Task 1: Review 10 SMS messages with PhishGuard alerts (with explanations)
3. Task 2: Review same 10 messages with generic alerts (no explanations)
4. Post-task questionnaire (comprehension, trust, preferences)

Metrics:
- Comprehension score (1-5 scale)
- Time to understand threat
- Trust in system decisions
- Preference for explanation vs binary alert
- Likelihood to follow recommendations

Success Criteria:
- Avg comprehension score ≥4.0/5
- >80% prefer explanations over binary alerts
- >75% would trust and follow recommendations
"""