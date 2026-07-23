import re
import math
import hashlib
import secrets
import string
import getpass

class PasswordEvaluator:
    def __init__(self):
        self.old_password_hashes = [
            hashlib.sha256("Password123!".encode()).hexdigest(),
            hashlib.sha256("Admin@2023".encode()).hexdigest()
        ]

    def check_complexity(self, password):
        pool_size = 0
        feedback = []

        if re.search(r'[a-z]', password): pool_size += 26
        else: feedback.append("Add lowercase letters.")
            
        if re.search(r'[A-Z]', password): pool_size += 26
        else: feedback.append("Add uppercase letters.")
            
        if re.search(r'\d', password): pool_size += 10
        else: feedback.append("Add numbers.")
            
        if re.search(r'[^a-zA-Z\d]', password): pool_size += 32
        else: feedback.append("Add special characters (e.g., !, @, #).")

        return pool_size, feedback

    def calculate_entropy(self, length, pool_size):
        if pool_size == 0 or length == 0: return 0
        return length * math.log2(pool_size)

    def is_reused(self, password):
        password_hash = hashlib.sha256(password.encode()).hexdigest()
        return password_hash in self.old_password_hashes

    def evaluate(self, password):
        if self.is_reused(password):
            return {"status": "Failed", "reason": "Password has been used previously."}

        length = len(password)
        if length < 8:
            return {"status": "Failed", "reason": "Password must be at least 8 characters long."}

        pool_size, feedback = self.check_complexity(password)
        entropy = self.calculate_entropy(length, pool_size)

        if entropy < 60:
            return {
                "status": "Weak",
                "entropy_bits": round(entropy, 2),
                "suggestions": feedback + ["Increase overall length."]
            }
        elif entropy < 80:
            return {
                "status": "Moderate",
                "entropy_bits": round(entropy, 2),
                "suggestions": ["Increase length or add missing character types for better security."]
            }
        else:
            return {
                "status": "Strong",
                "entropy_bits": round(entropy, 2),
                "suggestions": ["Password is secure."]
            }

    @staticmethod
    def generate_secure_password(length=16):
        alphabet = string.ascii_letters + string.digits + string.punctuation
        return ''.join(secrets.choice(alphabet) for _ in range(length))


if __name__ == "__main__":
    evaluator = PasswordEvaluator()
    
    print("=== Password Security Evaluator ===")
    
    
    user_password = getpass.getpass("Enter a password to evaluate: ")
    
    if not user_password:
        print("No password entered. Exiting tool.")
    else:
        print("\nAnalyzing...")
        result = evaluator.evaluate(user_password)
        
        
        print(f"Status:  {result.get('status')}")
        
        if 'reason' in result:
            print(f"Reason:  {result.get('reason')}")
            
        if 'entropy_bits' in result:
            print(f"Entropy: {result.get('entropy_bits')} bits")
            
        if result.get('suggestions'):
            print("Feedback:")
            for suggestion in result['suggestions']:
                print(f" - {suggestion}")
                
        
        if result.get('status') != "Strong":
            want_suggestion = input("\nWould you like to generate a secure alternative? (y/n): ")
            if want_suggestion.lower() == 'y':
                secure_alt = evaluator.generate_secure_password()
                print(f"\nGenerated Password: {secure_alt}")
                print("Make sure to save this in a secure password manager.")
            
        print("\nEvaluation complete. Exiting tool.")
