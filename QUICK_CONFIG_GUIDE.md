# ⚡ Quick Configuration Guide

**Goal:** Get your Vulnerability Scanner running in 15 minutes!

---

## 🎯 Step-by-Step Configuration

### Step 1: Validate Current Configuration (2 minutes)

Run the validation script to see what's missing:

```bash
python validate_config.py
```

This will tell you exactly what needs to be configured.

---

### Step 2: Get API Keys (10 minutes)

#### 🔑 1. Cohere API Key (CRITICAL - Required for AI features)

**Time:** 2 minutes

1. Go to: https://cohere.ai/
2. Click "Get Started" or "Sign Up"
3. Sign up with Google/GitHub (fastest)
4. Go to Dashboard → API Keys
5. Click "Create API Key"
6. Name it: "Vulnerability Scanner"
7. **Copy the key immediately** (it won't be shown again!)
8. Add to `.env`:
   ```
   COHERE_API_KEY=paste_your_key_here
   ```

**Free Tier:** 1000 API calls/month - Perfect for testing!

---

#### 🔑 2. MXToolbox API Key

**Time:** 2 minutes

1. Go to: https://mxtoolbox.com/api/
2. Click "Sign Up" or "Get API Key"
3. Choose free tier (100 requests/month)
4. Copy your API key
5. Add to `.env`:
   ```
   MXTOOLBOX_API_KEY=paste_your_key_here
   ```

---

#### 🔑 3. DNSDumpster API Key

**Time:** 2 minutes

1. Go to: https://dnsdumpster.com/
2. Create account or sign in
3. Navigate to API settings
4. Generate API key
5. Add to `.env`:
   ```
   DNSDUMPSTER_API_KEY=paste_your_key_here
   ```

---

#### 🔑 4. Mapbox Token (For Frontend Maps)

**Time:** 2 minutes

1. Go to: https://account.mapbox.com/
2. Sign up or log in (free tier available)
3. Go to "Access Tokens"
4. Copy the default public token (starts with `pk.`)
5. Add to `Frontend/.env`:
   ```
   VITE_MAPBOX_TOKEN=paste_your_token_here
   ```

---

#### 🔑 5. Gmail App Password (For Email Verification)

**Time:** 3 minutes

1. Enable 2-Factor Authentication on Google:
   - Go to: https://myaccount.google.com/security
   - Click "2-Step Verification"
   - Follow setup if not already enabled

2. Generate App Password:
   - Still on security page, scroll to "App passwords"
   - Click "App passwords"
   - Select "Mail" and your device
   - Click "Generate"
   - **Copy the 16-character password** (format: `abcd efgh ijkl mnop`)

3. Add to `.env`:
   ```
   MAIL_USERNAME=your_email@gmail.com
   MAIL_PASSWORD=abcd efgh ijkl mnop
   ```

**Note:** Use the app password, NOT your regular Gmail password!

---

### Step 3: Generate JWT Secret Key (1 minute)

**⚠️ CRITICAL:** Replace any default/placeholder JWT secret!

**Generate a secure key:**

```bash
python -c "import secrets; print(secrets.token_urlsafe(32))"
```

**Copy the output** and add to `.env`:
```
JWT_SECRET_KEY=paste_generated_key_here
```

---

### Step 4: Verify Configuration (1 minute)

Run validation again:

```bash
python validate_config.py
```

Should show: ✅ ALL CONFIGURATION CHECKS PASSED!

---

### Step 5: Start the Application (1 minute)

**Using Docker (Recommended):**

```bash
docker-compose up --build
```

**Wait for:**
- ✅ All containers to start
- ✅ Security tools to download (first time only)
- ✅ "Application startup complete" messages

**Access:**
- Frontend: http://localhost:5173
- Backend API: http://localhost:5000

---

## ✅ Quick Checklist

Before starting, ensure:

- [ ] All API keys obtained and added to `.env`
- [ ] JWT secret key generated (not placeholder)
- [ ] Gmail app password configured
- [ ] Mapbox token added to `Frontend/.env`
- [ ] Validation script passes: `python validate_config.py`
- [ ] Docker installed: `docker --version`

---

## 🆘 Troubleshooting

### "Missing COHERE_API_KEY"
- Get it from: https://cohere.ai/
- Add to root `.env` file

### "JWT_SECRET_KEY is placeholder"
- Generate new one: `python -c "import secrets; print(secrets.token_urlsafe(32))"`
- Replace in `.env`

### "Email not sending"
- Verify Gmail app password (not regular password)
- Check 2FA is enabled
- Verify `MAIL_USERNAME` and `MAIL_PASSWORD` in `.env`

### "Docker containers won't start"
- Check Docker Desktop is running
- Verify ports 5000, 5173, 27017, 6379, 8080 are available
- Check `.env` file exists in root directory

### "Frontend can't connect to backend"
- Verify `VITE_API_URL=http://localhost:5000` in `Frontend/.env`
- Check backend is running: `curl http://localhost:5000/api/debug/env`

---

## 📚 Additional Help

- **Detailed Setup:** See `SETUP_CHECKLIST.md`
- **System Check:** See `SYSTEM_CHECK_SUMMARY.md`
- **Full Documentation:** See `README.md`

---

## 🎉 You're Done!

Once all checks pass, you can:

1. **Start scanning:**
   - Open http://localhost:5173
   - Register an account
   - Start your first scan!

2. **Monitor logs:**
   ```bash
   docker-compose logs -f
   ```

3. **Stop when done:**
   ```bash
   docker-compose down
   ```

**Happy Scanning! 🚀**
