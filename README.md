# 🛡️ Cisco Auto-Containment (`cisco-auto-containment`)

Automated Security Operations Center (SOC) response tool built for **Windows + Python 3.15** using **Cisco Security APIs** and **Slack Webhooks**.

When a suspicious domain alert arrives, `cisco-auto-containment` executes a full containment pipeline in **under 60 seconds**:

1. **Investigate** — Check domain threat reputation via **Cisco Umbrella Investigate API**
2. **Block** — Block malicious domain via **Cisco Umbrella Enforcement API**
3. **Isolate** — Isolate infected endpoint via **Cisco Secure Endpoint (AMP) API**
4. **Notify** — Alert the SOC team immediately via **Slack Webhook**

---

## 📁 Project Structure

```text
cisco-auto-containment/
├── .env.example
├── .gitignore
├── requirements.txt
├── README.md
├── config.py
├── investigate.py
├── block_domain.py
├── isolate_device.py
├── notify.py
└── auto_contain.py
```

---

## ⚙️ Windows + Python 3.15 Setup Steps

Open **PowerShell** or **Command Prompt** inside the `cisco-auto-containment` folder and run:

### 1. Verify Python 3.15 Installation

```powershell
py --version
```

> **Note:** If `py` is not registered on your Windows PATH, use `python --version` instead (confirming Python 3.15.x).

### 2. (Recommended) Create and Activate a Virtual Environment

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
```

*(If your PowerShell uses `python`, run `python -m venv .venv`.)*

### 3. Install Required Dependencies

```powershell
py -m pip install -r requirements.txt
```

*(Or `python -m pip install -r requirements.txt` if using `python` directly.)*

### 4. Create Your `.env` Configuration File

Copy `.env.example` to `.env`:

```powershell
Copy-Item .env.example .env
```

By default, `DEMO_MODE=true` is enabled so you can run presentations safely with **zero real API keys**.

---

## 🔑 How to Get Cisco DevNet Sandbox & Slack Keys (For Live Mode)

To switch from Demo Mode to real Cisco APIs (`DEMO_MODE=false` in `.env`):

1. **Cisco DevNet Account & Sandboxes:**
   - Sign in at [developer.cisco.com](https://developer.cisco.com/) and open **DevNet Sandbox** (`Sandboxes` > `Security`).
   - Reserve or launch the **Cisco Umbrella** and **Cisco Secure Endpoint (AMP)** sandboxes (or use your organization's Cisco Security dashboard).

2. **Umbrella Investigate API Key (`UMBRELLA_API_KEY`):**
   - In the Umbrella dashboard, go to **Admin > API Keys** (or use the DevNet Umbrella Sandbox token).
   - Generate/copy the **Investigate** token and paste it into `UMBRELLA_API_KEY`.

3. **Umbrella Enforcement API Key (`UMBRELLA_ENFORCE_KEY`):**
   - In the Umbrella dashboard, go to **Policies > Policy Components > Integrations**.
   - Click **Add**, name your custom integration (e.g., `SOC-Auto-Containment`), enable it, and copy the **Customer Key** from the generated API URL (`?customerKey=...`).
   - Paste that value into `UMBRELLA_ENFORCE_KEY`.

4. **Cisco Secure Endpoint / AMP Credentials (`AMP_CLIENT_ID`, `AMP_API_KEY`):**
   - Open the **Cisco Secure Endpoint** console (or DevNet AMP Sandbox).
   - Go to **Accounts > API Credentials** > **New API Credential** with **Read & Write** scope.
   - Copy the `3rd Party API Client ID` (`AMP_CLIENT_ID`) and `API Key` (`AMP_API_KEY`).
   - Copy a test machine's **Connector GUID** from **Management > Computers** to pass via `--guid`.

5. **Slack Incoming Webhook (`SLACK_WEBHOOK_URL`):**
   - Go to [api.slack.com/apps](https://api.slack.com/apps) > **Create New App** > **Incoming Webhooks** > toggle **On** > **Add New Webhook to Workspace**.
   - Select your SOC channel and copy the webhook URL into `SLACK_WEBHOOK_URL`.

6. **Enable Live Mode:**
   - Set `DEMO_MODE=false` inside `.env`.

---

## 🚀 How to Run the Demo

### Option A: Malicious Domain Demo (Full 4-Step Containment)

```powershell
py auto_contain.py --domain internetbadguys.com --guid abc-123 --demo
```

Or using `python`:

```powershell
python auto_contain.py --domain internetbadguys.com --guid abc-123 --demo
```

Other simulated malicious domains in Demo Mode include anything containing `evil` or `phish` (e.g., `evil-login-portal.com` or `corp-phish-alert.net`).

### Option B: Run with Default Arguments

Runs automatically with `domain=internetbadguys.com` and `guid=TEST-GUID-123`:

```powershell
py auto_contain.py --demo
```

### Option C: Safe Domain Demo (Early Exit at Step 1)

```powershell
py auto_contain.py --domain cisco.com --guid abc-123 --demo
```

### Option D: Live Mode Execution (Requires Real `.env` Keys & `DEMO_MODE=false`)

```powershell
py auto_contain.py --domain internetbadguys.com --guid <REAL-CONNECTOR-GUID>
```

---

## 🎥 How to Record Your Demo on Windows (`Windows + Alt + R`)

For your intern presentation or DevNet showcase video:

1. Open **Windows Terminal** / **PowerShell** inside `cisco-auto-containment` and enlarge the font (`Ctrl + +`) so output is easy to read.
2. Clear the screen with `cls`.
3. Press **`Windows + Alt + R`** to start screen recording via **Xbox Game Bar** (a small recording timer appears in the corner).
4. Run the demo command:
   ```powershell
   py auto_contain.py --domain internetbadguys.com --guid abc-123 --demo
   ```
5. Optionally run a safe domain check (`--domain cisco.com`) to show Step 1 filtering.
6. Press **`Windows + Alt + R`** again to stop recording.
7. Find your saved MP4 video in `C:\Users\<YourUsername>\Videos\Captures\`.
