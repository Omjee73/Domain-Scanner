# 🚀 Setup Checklist - Vulnerability Scanner

**Status:** ⚠️ **REQUIRES CONFIGURATION** - This project needs setup before it can run.

This document outlines everything you need to configure to get this Vulnerability Scanner running on your system.

---

## ✅ Pre-Flight Checklist

### 1. **System Requirements** ✅

Check if you have these installed:

- [ ] **Docker Desktop** (Recommended) OR
- [ ] **Python 3.9+** (if running manually)
- [ ] **Node.js 16+** (if running manually)
- [ ] **MongoDB** (if running manually)
- [ ] **Redis** (if running manually)
- [ ] **Git** (for cloning repositories)

**Quick Check:**
```bash
docker --version      # Should show Docker version
python --version      # Should show Python 3.9+
node --version        # Should show Node.js 16+
```

---

## 🔧 Required Configuration Steps

### Step 1: Create Environment Files

You need to create **3 `.env` files** with your configuration:

#### A. Root `.env` (for Docker - REQUIRED)

**Location:** `./.env` (root of project)

```bash
# ==========================================
# ROOT ENVIRONMENT FOR DOCKER-COMPOSE
# ==========================================

# Flask-Mail Configuration (REQUIRED)
MAIL_SERVER=smtp.gmail.com
MAIL_PORT=587
MAIL_USE_TLS=True
MAIL_USERNAME=your_email@gmail.com
MAIL_PASSWORD=your_app_password_here

# JWT Secret Key (REQUIRED - Generate a strong random string)
JWT_SECRET_KEY=your_super_secret_jwt_key_here_change_this

# MongoDB Connection (REQUIRED - for Docker use 'mongo' as hostname)
MONGO_URI=mongodb://mongo:27017/subdomain_scanner

# Tools Directory (REQUIRED - absolute path inside container)
TOOLS_DIR=/app/tools

# API Keys (REQUIRED)
MXTOOLBOX_API_KEY=your_mxtoolbox_api_key
DNSDUMPSTER_API_KEY=your_dnsdumpster_api_key
COHERE_API_KEY=your_cohere_api_key

# Celery & Redis (REQUIRED for background tasks)
CELERY_BROKER_URL=redis://redis:6379/0
CELERY_RESULT_BACKEND=redis://redis:6379/0

# OWASP ZAP Configuration (OPTIONAL - set to false to disable)
ZAP_ENABLED=true
ZAP_ADDRESS=zap
ZAP_PORT=8080
ZAP_API_KEY=your_zap_api_key

# Auto-scan domain (OPTIONAL - for scheduled scans)
AUTO_SCAN_DOMAIN=example.com
TZ=Asia/Kolkata
```

#### B. Backend `.env` (if running manually - OPTIONAL)

**Location:** `Backend/.env`

```bash
# Same as root .env but with localhost instead of 'mongo'
MONGO_URI=mongodb://localhost:27017/subdomain_scanner
TOOLS_DIR=C:/path/to/your/tools  # Windows
# TOOLS_DIR=/usr/local/bin         # Linux/macOS
```

#### C. Frontend `.env` (REQUIRED)

**Location:** `Frontend/.env`

```bash
# Backend API URL
VITE_API_URL=http://localhost:5000

# Mapbox Access Token (for IP geolocation maps)
VITE_MAPBOX_TOKEN=your_mapbox_public_token_here
```

---

### Step 2: Get API Keys (REQUIRED)

You need to obtain API keys from these services:

#### 🔑 1. MXToolbox API Key
- **Purpose:** DNS and mail server diagnostics
- **Get it:** https://mxtoolbox.com/api/
- **Free tier:** 100 requests/month
- **Add to:** `.env` as `MXTOOLBOX_API_KEY`

#### 🔑 2. DNSDumpster API Key
- **Purpose:** DNS reconnaissance
- **Get it:** https://dnsdumpster.com/
- **Add to:** `.env` as `DNSDUMPSTER_API_KEY`

#### 🔑 3. Cohere API Key ⚠️ CRITICAL
- **Purpose:** AI-powered vulnerability analysis
- **Get it:** https://cohere.ai/
- **Free tier:** 1000 API calls/month
- **Add to:** `.env` as `COHERE_API_KEY`
- **⚠️ Without this, AI features won't work!**

#### 🔑 4. Gmail App Password (for email)
- **Purpose:** Send verification emails
- **Steps:**
  1. Enable 2FA on Google account
  2. Go to https://myaccount.google.com/apppasswords
  3. Generate app password for "Mail"
  4. Copy 16-character password
- **Add to:** `.env` as `MAIL_PASSWORD`

#### 🔑 5. Mapbox Token (for frontend maps)
- **Purpose:** IP geolocation visualization
- **Get it:** https://account.mapbox.com/access-tokens/
- **Free tier:** Available
- **Add to:** `Frontend/.env` as `VITE_MAPBOX_TOKEN`

#### 🔑 6. OWASP ZAP API Key (OPTIONAL)
- **Purpose:** Vulnerability scanning
- **Get it:** Start ZAP, go to Tools → Options → API
- **Add to:** `.env` as `ZAP_API_KEY`
- **Or disable:** Set `ZAP_ENABLED=false`

---

### Step 3: Generate JWT Secret Key (REQUIRED)

**⚠️ CRITICAL:** You MUST generate a secure JWT secret key.

**Option 1: Python**
```bash
python -c "import secrets; print(secrets.token_urlsafe(32))"
```

**Option 2: OpenSSL**
```bash
openssl rand -base64 32
```

**Option 3: Node.js**
```bash
node -e "console.log(require('crypto').randomBytes(32).toString('base64'))"
```

**Copy the output** and add to `.env` as `JWT_SECRET_KEY`

---

### Step 4: Choose Deployment Method

#### 🐳 Option A: Docker (RECOMMENDED - Easiest)

**Pros:**
- ✅ All dependencies included
- ✅ No manual tool installation
- ✅ Consistent environment
- ✅ Easy to start/stop

**Steps:**

1. **Create root `.env` file** (see Step 1A above)

2. **Create `Frontend/.env` file** (see Step 1C above)

3. **Start all services:**
   ```bash
   docker-compose up --build
   ```

4. **Access application:**
   - Frontend: http://localhost:5173
   - Backend API: http://localhost:5000

**That's it!** Docker handles:
- ✅ MongoDB installation
- ✅ Redis installation
- ✅ Security tools download (via `init_tools.py`)
- ✅ Python dependencies
- ✅ Node.js dependencies

---

#### 💻 Option B: Manual Installation (Advanced)

**Only use this if you can't use Docker!**

**Steps:**

1. **Install MongoDB:**
   ```bash
   # Windows: Download from https://www.mongodb.com/try/download/community
   # Linux:
   sudo apt install mongodb
   sudo systemctl start mongod
   
   # macOS:
   brew install mongodb-community
   brew services start mongodb-community
   ```

2. **Install Redis:**
   ```bash
   # Windows: Download from https://redis.io/download
   # Linux:
   sudo apt install redis-server
   sudo systemctl start redis
   
   # macOS:
   brew install redis
   brew services start redis
   ```

3. **Backend Setup:**
   ```bash
   cd Backend
   python -m venv venv
   
   # Windows:
   venv\Scripts\activate
   # Linux/macOS:
   source venv/bin/activate
   
   pip install -r requirements.txt
   python init_tools.py  # Downloads security tools
   ```

4. **Frontend Setup:**
   ```bash
   cd Frontend
   npm install
   ```

5. **Start Services:**
   ```bash
   # Terminal 1: MongoDB (if not running as service)
   mongod
   
   # Terminal 2: Redis (if not running as service)
   redis-server
   
   # Terminal 3: Backend
   cd Backend
   source venv/bin/activate  # or venv\Scripts\activate on Windows
   python main.py
   
   # Terminal 4: Celery Worker
   cd Backend
   source venv/bin/activate
   celery -A tasks worker --loglevel=info --pool=solo
   
   # Terminal 5: Frontend
   cd Frontend
   npm run dev
   ```

---

## ⚠️ Known Issues & Fixes

### Issue 1: Hardcoded Windows Path in `main.py`

**Location:** `Backend/main.py` line 74

**Problem:**
```python
SUBFINDER_PATH = os.path.join(tools_dir, 'subfinder.exe')  # Windows-specific!
```

**Fix:** This is handled automatically by `tool_manager.py`, but if you see errors, the tool manager will download the correct binary for your OS.

### Issue 2: Missing `.env` Files

**Problem:** Application won't start without `.env` files

**Solution:** Create all 3 `.env` files as described in Step 1

### Issue 3: API Keys Not Set

**Problem:** Features won't work without API keys

**Solution:** Get all API keys from Step 2 and add to `.env`

### Issue 4: Security Tools Not Found

**Problem:** Scans fail with "tool not found" errors

**Solution:**
- **Docker:** Tools are auto-downloaded during build
- **Manual:** Run `python Backend/init_tools.py` to download tools

---

## ✅ Verification Checklist

After setup, verify everything works:

### 1. Check Docker Containers (if using Docker)
```bash
docker-compose ps
# Should show: backend, frontend, mongo, redis, celery-worker, celery-beat, zap
```

### 2. Check Backend API
```bash
curl http://localhost:5000/api/debug/env
# Should return environment variables (without sensitive values)
```

### 3. Check Frontend
- Open http://localhost:5173
- Should see login/register page

### 4. Check MongoDB Connection
```bash
# Docker:
docker exec -it mongo-db mongosh

# Manual:
mongosh
use subdomain_scanner
show collections
```

### 5. Check Redis Connection
```bash
# Docker:
docker exec -it redis redis-cli ping
# Should return: PONG

# Manual:
redis-cli ping
```

### 6. Check Security Tools
```bash
# Docker:
docker exec flask-backend ls -la /app/tools/
# Should show: dnsx, httpx, nuclei, ffuf, etc.

# Manual:
ls Backend/tools/
```

---

## 🚨 Critical Missing Items

Based on the codebase analysis, you **MUST** configure:

1. ✅ **Root `.env` file** - Contains all backend configuration
2. ✅ **Frontend `.env` file** - Contains API URL and Mapbox token
3. ✅ **API Keys** - MXToolbox, DNSDumpster, Cohere (required)
4. ✅ **JWT Secret Key** - Must be generated (required)
5. ✅ **Email Configuration** - Gmail app password (required for registration)
6. ✅ **Mapbox Token** - For frontend maps (required)

---

## 📝 Quick Start Commands

### Docker (Recommended)
```bash
# 1. Create .env files (see Step 1)
# 2. Get API keys (see Step 2)
# 3. Start everything:
docker-compose up --build

# View logs:
docker-compose logs -f

# Stop everything:
docker-compose down
```

### Manual
```bash
# 1. Create .env files
# 2. Get API keys
# 3. Install dependencies (see Option B above)
# 4. Start each service in separate terminals
```

---

## 🆘 Troubleshooting

### Backend won't start
- ✅ Check `.env` file exists in root
- ✅ Check MongoDB is running
- ✅ Check all required API keys are set
- ✅ Check JWT_SECRET_KEY is set

### Frontend won't connect to backend
- ✅ Check `Frontend/.env` has `VITE_API_URL=http://localhost:5000`
- ✅ Check backend is running on port 5000
- ✅ Check CORS is enabled (it is by default)

### Tools not found
- ✅ Run `python Backend/init_tools.py` manually
- ✅ Check `TOOLS_DIR` in `.env` points to correct path
- ✅ Check tools directory has executable permissions

### Email not sending
- ✅ Verify Gmail app password (not regular password)
- ✅ Enable 2FA on Google account
- ✅ Check `MAIL_USERNAME` and `MAIL_PASSWORD` in `.env`

---

## 📚 Additional Resources

- **Full README:** See `README.md` for comprehensive documentation
- **Tools Setup:** See `Backend/TOOLS_README.md` for tool installation
- **Quick Start:** See `Backend/QUICKSTART.md` for quick reference

---

## ✅ Final Checklist

Before running the application, ensure:

- [ ] Root `.env` file created with all required variables
- [ ] Frontend `.env` file created
- [ ] All API keys obtained and added to `.env`
- [ ] JWT secret key generated and added to `.env`
- [ ] Gmail app password configured
- [ ] Mapbox token obtained
- [ ] Docker installed (if using Docker method)
- [ ] MongoDB and Redis running (if using manual method)
- [ ] Security tools downloaded (via `init_tools.py` or Docker build)

---

**Once all items are checked, you're ready to run!** 🚀

Start with: `docker-compose up --build` (Docker) or follow manual installation steps.
