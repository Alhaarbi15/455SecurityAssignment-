# 1) Input Validation (prevents tampering)
def validate_submission(text):
    if len(text) > 5000:
        raise ValueError("Submission too long")
    if "<script>" in text.lower():
        raise ValueError("Malicious script detected")
    return text


# 2) Role-Based Authorization Check (Prevents Privilege Escalation)
def allow_grade_edit(user_role):
    if user_role != "teacher":
        raise PermissionError("Access denied")
    return True


# 3) Rate Limiting (protects authentication service)
from time import time

login_attempts = {}

def rate_limit(user):
    now = time()
    if user not in login_attempts:
        login_attempts[user] = [now]
    else:
        login_attempts[user] = [t for t in login_attempts[user] if now - t < 60]
        if len(login_attempts[user]) > 5:
            raise Exception("Too many login attempts")
        login_attempts[user].append(now)
