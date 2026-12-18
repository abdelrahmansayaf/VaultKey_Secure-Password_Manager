# VaultKey — Secure Password Manager

A local Flask web app built as a Cryptography practical project.

## Cryptography used
1. **AES-256-GCM** encrypts each saved password. A fresh random 96-bit nonce is generated for every entry. GCM also authenticates ciphertext, detecting tampering.
2. **PBKDF2-HMAC-SHA256** derives cryptographic keys from the master password using a random 128-bit salt and 600,000 iterations. One derived value verifies the master password; a separately salted derived value is used as the AES key.

## Requirements
- Python 3.10+
- pip

## Run on Windows
1. Extract the ZIP.
2. Open the extracted folder.
3. Open Command Prompt / PowerShell in that folder.
4. Run:

```bash
py -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
py app.py
```

5. Open `http://127.0.0.1:5000` in your browser.
6. On first launch, create a master password (at least 10 characters). Later, use the same password to unlock the vault.

## Run on macOS / Linux

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python app.py
```

Then open `http://127.0.0.1:5000`.

## Features
- Create and unlock a local password vault
- Add website/service, username/email, password, and notes
- Encrypt passwords before saving them in SQLite
- Decrypt passwords only while the vault is unlocked
- Show/hide and copy saved passwords
- Search saved accounts
- Generate a random 20-character password
- Delete entries and lock the vault

## Database
The app creates `vault.db` automatically in the project folder. It contains:
- `vault`: random salts and a PBKDF2-derived verifier (never the master password)
- `entries`: service and username metadata, AES-GCM ciphertext, nonce, and notes

## Important limitations for a student demo
- This is a local classroom demonstration, not a production password manager.
- The app is designed for one local user and one running server process.
- The in-memory encryption key is cleared when you lock the vault or stop the server. After restarting the server, sign in again.
- Keep your master password safe. There is no password recovery.
- Service names, usernames, and notes are stored as readable metadata; only the password field is encrypted.
- Do not expose this development server to the public internet. For production, add CSRF protection, rate limiting, secure deployment/session management, encrypted backups, and stronger operational controls.
