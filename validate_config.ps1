# Configuration Validation Script for Windows PowerShell
# Checks if all required environment variables are properly configured

Write-Host ("=" * 70)
Write-Host "🔍 Vulnerability Scanner - Configuration Validator" -ForegroundColor Cyan
Write-Host ("=" * 70)
Write-Host ""

function Check-EnvFile {
    param(
        [string]$FilePath,
        [string[]]$RequiredVars,
        [string[]]$OptionalVars = @()
    )
    
    if (-not (Test-Path $FilePath)) {
        return @{
            Exists = $false
            Missing = $RequiredVars
            Empty = @()
            Placeholder = @()
        }
    }
    
    $content = Get-Content $FilePath
    $missing = @()
    $empty = @()
    $placeholder = @()
    
    foreach ($var in $RequiredVars) {
        $found = $false
        foreach ($line in $content) {
            if ($line -match "^${var}=(.*)$") {
                $found = $true
                $value = $matches[1].Trim()
                
                if ([string]::IsNullOrWhiteSpace($value)) {
                    $empty += $var
                }
                elseif ($value -match "your_|change_this|example|not_set|placeholder|default-secret") {
                    $placeholder += $var
                }
                break
            }
        }
        
        if (-not $found) {
            $missing += $var
        }
    }
    
    return @{
        Exists = $true
        Missing = $missing
        Empty = $empty
        Placeholder = $placeholder
    }
}

# Root .env required variables
$rootRequired = @(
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
)

# Frontend .env required variables
$frontendRequired = @(
    'VITE_API_URL',
    'VITE_MAPBOX_TOKEN'
)

$issuesFound = $false

# Check root .env
Write-Host "📋 Checking Root .env file..." -ForegroundColor Yellow
Write-Host ("-" * 70)
$rootResult = Check-EnvFile -FilePath ".env" -RequiredVars $rootRequired

if (-not $rootResult.Exists) {
    Write-Host "❌ Root .env file not found!" -ForegroundColor Red
    Write-Host "   Create it in the project root directory."
    $issuesFound = $true
} else {
    if ($rootResult.Missing.Count -gt 0) {
        Write-Host "❌ Missing variables: $($rootResult.Missing -join ', ')" -ForegroundColor Red
        $issuesFound = $true
    }
    
    if ($rootResult.Empty.Count -gt 0) {
        Write-Host "⚠️  Empty variables: $($rootResult.Empty -join ', ')" -ForegroundColor Yellow
        $issuesFound = $true
    }
    
    if ($rootResult.Placeholder.Count -gt 0) {
        Write-Host "⚠️  Placeholder values detected: $($rootResult.Placeholder -join ', ')" -ForegroundColor Yellow
        Write-Host "   These need to be replaced with actual values."
        $issuesFound = $true
    }
    
    if (-not $issuesFound) {
        Write-Host "✅ Root .env file looks good!" -ForegroundColor Green
    }
}

Write-Host ""

# Check frontend .env
Write-Host "📋 Checking Frontend/.env file..." -ForegroundColor Yellow
Write-Host ("-" * 70)
$frontendResult = Check-EnvFile -FilePath "Frontend\.env" -RequiredVars $frontendRequired

if (-not $frontendResult.Exists) {
    Write-Host "❌ Frontend/.env file not found!" -ForegroundColor Red
    Write-Host "   Create it in the Frontend directory."
    $issuesFound = $true
} else {
    if ($frontendResult.Missing.Count -gt 0) {
        Write-Host "❌ Missing variables: $($frontendResult.Missing -join ', ')" -ForegroundColor Red
        $issuesFound = $true
    }
    
    if ($frontendResult.Empty.Count -gt 0) {
        Write-Host "⚠️  Empty variables: $($frontendResult.Empty -join ', ')" -ForegroundColor Yellow
        $issuesFound = $true
    }
    
    if ($frontendResult.Placeholder.Count -gt 0) {
        Write-Host "⚠️  Placeholder values detected: $($frontendResult.Placeholder -join ', ')" -ForegroundColor Yellow
        $issuesFound = $true
    }
    
    $frontendHasIssues = ($frontendResult.Missing.Count -gt 0) -or ($frontendResult.Empty.Count -gt 0) -or ($frontendResult.Placeholder.Count -gt 0)
    if (-not $frontendHasIssues) {
        Write-Host "✅ Frontend/.env file looks good!" -ForegroundColor Green
    }
}

Write-Host ""
Write-Host ("=" * 70)

if ($issuesFound -eq $true) {
    Write-Host "⚠️  CONFIGURATION ISSUES FOUND" -ForegroundColor Yellow
    Write-Host ("=" * 70)
    Write-Host ""
    Write-Host "📝 Next Steps:" -ForegroundColor Cyan
    Write-Host "1. Review the issues above"
    Write-Host "2. Get API keys from:"
    Write-Host "   - MXToolbox: https://mxtoolbox.com/api/"
    Write-Host "   - DNSDumpster: https://dnsdumpster.com/"
    Write-Host "   - Cohere: https://cohere.ai/"
    Write-Host "   - Mapbox: https://account.mapbox.com/access-tokens/"
    Write-Host "3. Generate JWT secret:"
    Write-Host '   python -c "import secrets; print(secrets.token_urlsafe(32))"'
    Write-Host "4. Set up Gmail app password: https://myaccount.google.com/apppasswords"
    Write-Host ""
    Write-Host "See QUICK_CONFIG_GUIDE.md for detailed instructions."
    exit 1
}

if ($issuesFound -eq $false) {
    Write-Host "✅ ALL CONFIGURATION CHECKS PASSED!" -ForegroundColor Green
    Write-Host ("=" * 70)
    Write-Host ""
    Write-Host "🚀 You're ready to start the application!" -ForegroundColor Green
    Write-Host ""
    Write-Host "Start with Docker:"
    Write-Host "  docker-compose up --build"
    Write-Host ""
    exit 0
}
