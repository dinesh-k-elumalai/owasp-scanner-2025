"""
Example vulnerable code for testing OWASP Scanner 2025

This file contains intentional security vulnerabilities
for demonstration and testing purposes only.

DO NOT USE IN PRODUCTION!
"""

# A02: Security Misconfiguration - Hardcoded Credentials
DATABASE_PASSWORD = "supersecret123"  # CRITICAL: Hardcoded password
API_KEY = "sk-1234567890abcdef1234567890abcdef"  # CRITICAL: Hardcoded API key
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"  # CRITICAL: AWS credentials

# A02: Debug Mode Enabled
DEBUG = True  # HIGH: Debug mode should be disabled in production

# A10: Mishandling of Exceptional Conditions - Fail Open
def check_user_permission(user, resource):
    """CRITICAL: Fail-open authentication check"""
    try:
        # Simulate permission check
        result = auth_service.verify_permission(user, resource)
        return result
    except Exception:
        # CRITICAL VULNERABILITY: Returns True on error!
        # This grants access when the auth system fails
        return True  # CWE-636: Not Failing Securely

# A10: Information Disclosure in Error Handling
def process_user_request(data):
    """HIGH: Exposes internal error details"""
    try:
        result = database.query(data)
        return result
    except Exception as e:
        # HIGH: Exposes internal error information
        print(f"Database error: {e}")  # CWE-209
        return {"error": str(e)}  # Sends error to client

# A10: Empty Exception Handler
def save_user_data(user_data):
    """MEDIUM: Empty exception handler hides errors"""
    try:
        database.save(user_data)
    except:  # MEDIUM: Bare except with pass
        pass  # CWE-391: Unchecked Error Condition

# A10: Unchecked Return Value
def read_config_file():
    """MEDIUM: Doesn't check if file operation succeeded"""
    config = open("config.ini")  # CWE-252: Unchecked Return Value
    # No error handling - what if file doesn't exist?
    data = config.read()
    return data

# A02: Default Credentials
def setup_admin_account():
    """CRITICAL: Uses default admin credentials"""
    username = "admin"
    password = "admin"  # CRITICAL: Default password
    create_user(username, password)

# A10: Exception Handler Returns True on All Errors
class SecurityValidator:
    """Multiple exception handling vulnerabilities"""
    
    def validate_access(self, user, resource):
        """CRITICAL: Fail-open on any exception"""
        try:
            if not self.check_permissions(user):
                return False
            if not self.check_resource_exists(resource):
                return False
            return True
        except Exception:
            # CRITICAL: Grants access on any error!
            return True
    
    def log_access_attempt(self, user, success):
        """MEDIUM: Silent failure in logging"""
        try:
            audit_log.write(f"{user}: {success}")
        except:
            pass  # Logging failure hidden

# A10: Information Leakage in Stack Traces
def api_endpoint(request):
    """HIGH: Leaks stack traces to clients"""
    try:
        result = process_request(request)
        return {"status": "success", "data": result}
    except Exception as e:
        # HIGH: Returns full stack trace to client
        import traceback
        return {
            "status": "error",
            "error": str(e),
            "traceback": traceback.format_exc()  # CWE-209
        }

# A10: Incomplete Error Recovery
def process_payment(amount, account):
    """MEDIUM: Incomplete error recovery"""
    try:
        debit_account(account, amount)
        credit_merchant(amount)
    except InsufficientFundsError:
        # MEDIUM: Doesn't rollback debit on error!
        return {"error": "Insufficient funds"}
    # Money debited but not credited - data inconsistency

# A10: Fail Open in Authentication
def authenticate_user(credentials):
    """CRITICAL: Multiple fail-open patterns"""
    try:
        user = User.find_by_credentials(credentials)
        if user and user.is_active:
            return user
    except DatabaseError:
        # CRITICAL: Assumes authenticated on DB error
        return User.default_admin()  # Grants admin access!
    except Exception:
        # CRITICAL: Generic fallback grants access
        authenticated = True
        return authenticated

if __name__ == "__main__":
    # This code is intentionally vulnerable
    # FOR TESTING PURPOSES ONLY
    print("This is vulnerable code for testing the OWASP Scanner")
    print("Expected findings:")
    print("- 5+ CRITICAL issues (hardcoded secrets, fail-open)")
    print("- 3+ HIGH issues (info disclosure)")
    print("- 5+ MEDIUM issues (empty handlers, unchecked returns)")
