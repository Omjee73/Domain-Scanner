#!/usr/bin/env python3
"""
Configuration Validation Script
Checks if all required environment variables are properly configured
"""
import os
from pathlib import Path
from dotenv import load_dotenv

def check_env_file(file_path, required_vars, optional_vars=None):
    """Check if environment file has all required variables"""
    if not Path(file_path).exists():
        return False, f"File not found: {file_path}"
    
    load_dotenv(file_path)
    
    missing = []
    empty = []
    placeholder = []
    
    for var in required_vars:
        value = os.getenv(var)
        if value is None:
            missing.append(var)
        elif value.strip() == '':
            empty.append(var)
        elif any(placeholder_text in value.lower() for placeholder_text in ['your_', 'change_this', 'example', 'not_set', 'placeholder']):
            placeholder.append(var)
    
    optional_missing = []
    if optional_vars:
        for var in optional_vars:
            value = os.getenv(var)
            if value is None or value.strip() == '':
                optional_missing.append(var)
    
    return {
        'exists': True,
        'missing': missing,
        'empty': empty,
        'placeholder': placeholder,
        'optional_missing': optional_missing
    }

def generate_jwt_secret():
    """Generate a secure JWT secret key"""
    import secrets
    return secrets.token_urlsafe(32)

def main():
    print("=" * 70)
    print("🔍 Vulnerability Scanner - Configuration Validator")
    print("=" * 70)
    print()
    
    # Root .env required variables
    root_required = [
        'MAIL_SERVER',
        'MAIL_PORT',
        'MAIL_USE_TLS',
        'MAIL_USERNAME',
        'MAIL_PASSWORD',
        'JWT_SECRET_KEY',
        'MONGO_URI',
        'TOOLS_DIR',
        'MXTOOLBOX_API_KEY',
        'DNSDUMPSTER_API_KEY',
        'COHERE_API_KEY',
        'CELERY_BROKER_URL',
        'CELERY_RESULT_BACKEND'
    ]
    
    root_optional = [
        'ZAP_ENABLED',
        'ZAP_ADDRESS',
        'ZAP_PORT',
        'ZAP_API_KEY',
        'AUTO_SCAN_DOMAIN',
        'TZ'
    ]
    
    # Frontend .env required variables
    frontend_required = [
        'VITE_API_URL',
        'VITE_MAPBOX_TOKEN'
    ]
    
    # Check root .env
    print("📋 Checking Root .env file...")
    print("-" * 70)
    root_result = check_env_file('.env', root_required, root_optional)
    
    if not root_result['exists']:
        print("❌ Root .env file not found!")
        print("   Create it in the project root directory.")
        return 1
    
    # Check for issues
    issues_found = False
    
    if root_result['missing']:
        print(f"❌ Missing variables: {', '.join(root_result['missing'])}")
        issues_found = True
    
    if root_result['empty']:
        print(f"⚠️  Empty variables: {', '.join(root_result['empty'])}")
        issues_found = True
    
    if root_result['placeholder']:
        print(f"⚠️  Placeholder values detected: {', '.join(root_result['placeholder'])}")
        print("   These need to be replaced with actual values.")
        issues_found = True
    
    if root_result['optional_missing']:
        print(f"ℹ️  Optional variables not set: {', '.join(root_result['optional_missing'])}")
        print("   These are optional but recommended.")
    
    if not issues_found:
        print("✅ Root .env file looks good!")
    
    print()
    
    # Check frontend .env
    print("📋 Checking Frontend/.env file...")
    print("-" * 70)
    frontend_result = check_env_file('Frontend/.env', frontend_required)
    
    if not frontend_result['exists']:
        print("❌ Frontend/.env file not found!")
        print("   Create it in the Frontend directory.")
        issues_found = True
    else:
        if frontend_result['missing']:
            print(f"❌ Missing variables: {', '.join(frontend_result['missing'])}")
            issues_found = True
        
        if frontend_result['empty']:
            print(f"⚠️  Empty variables: {', '.join(frontend_result['empty'])}")
            issues_found = True
        
        if frontend_result['placeholder']:
            print(f"⚠️  Placeholder values detected: {', '.join(frontend_result['placeholder'])}")
            issues_found = True
        
        if not (frontend_result['missing'] or frontend_result['empty'] or frontend_result['placeholder']):
            print("✅ Frontend/.env file looks good!")
    
    print()
    print("=" * 70)
    
    if issues_found:
        print("⚠️  CONFIGURATION ISSUES FOUND")
        print("=" * 70)
        print()
        print("📝 Next Steps:")
        print("1. Review the issues above")
        print("2. Get API keys from:")
        print("   - MXToolbox: https://mxtoolbox.com/api/")
        print("   - DNSDumpster: https://dnsdumpster.com/")
        print("   - Cohere: https://cohere.ai/")
        print("   - Mapbox: https://account.mapbox.com/access-tokens/")
        print("3. Generate JWT secret:")
        print(f"   python -c \"import secrets; print(secrets.token_urlsafe(32))\"")
        print("4. Set up Gmail app password: https://myaccount.google.com/apppasswords")
        print()
        print("See SETUP_CHECKLIST.md for detailed instructions.")
        return 1
    else:
        print("✅ ALL CONFIGURATION CHECKS PASSED!")
        print("=" * 70)
        print()
        print("🚀 You're ready to start the application!")
        print()
        print("Start with Docker:")
        print("  docker-compose up --build")
        print()
        return 0

if __name__ == "__main__":
    exit(main())
