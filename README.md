
# SecureExam — Cryptography Lab Demo

A responsive Flask web application demonstrating secure examination-paper transmission. The project follows the supplied 12-page assignment brief: Teacher, Exam Controller and Attacker roles; custom RSA key generation using Miller–Rabin; RSA decryption using CRT; AES encryption; ElGamal signatures; SHA-256 integrity checks; and a weak-key versus real-key factorization exercise.

## 1. Requirements

- Python 3.10 or newer
- pip
- Internet connection only for loading Google Fonts (the app itself runs locally)

## 2. Installation

### Windows (PowerShell)

```powershell
cd SecureExam
py -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
python app.py
```

### macOS / Linux

```bash
cd SecureExam
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
python app.py
```

Open **http://127.0.0.1:5000** in your browser. Stop the server with Ctrl+C.

## 3. Recommended demonstration sequence

1. Register a normal **Exam Controller** account (2048-bit RSA). RSA key generation uses your own Miller–Rabin prime generator.
2. Register a second controller using **Test Controller · weak 48-bit RSA (lab only)**. This is still the Exam Controller role, but uses two 24-bit primes for the assignment's factorization exercise.
3. Register a **Teacher** account. RSA keys and an ElGamal signing key pair are generated.
4. Sign in as Teacher, choose a sample PDF, select either controller, and click **Encrypt & transmit**. Send one paper to the weak Test Controller and another to the normal 2048-bit controller.
5. Sign in as Exam Controller. Click **Verify** to run RSA-CRT decryption, AES-GCM authenticated decryption, SHA-256 comparison and ElGamal signature verification. Click **Open** only after verification succeeds.
6. Register an **Attacker** account and sign in. Open **Attack lab**.
7. Choose the paper sent to the weak Test Controller and click **Break weak key**. The lab factors that controller's actual 48-bit modulus, recovers its private exponent and AES key, and decrypts the intercepted paper.
8. Choose the paper sent to the normal controller and click **Test real key** to attempt trial division against the controller's real 2048-bit RSA modulus. The attempt stops after 60 seconds and reports that it was not factored within the time limit.
9. Optional: click **Tamper** on an intercepted paper, then return to the controller and click **Verify**. The ciphertext alteration should cause authenticated decryption to fail and the paper to be marked Tampered.

## 4. Cryptography implemented

| Requirement | Implementation |
|---|---|
| RSA primes | Custom probable-prime generator and Miller–Rabin test |
| RSA public/private keys | Custom RSA key generation, modular inverse and exponentiation |
| CRT | RSA private operation using `dp`, `dq`, and `q⁻¹ mod p` |
| AES | AES-128-GCM with a fresh random key and nonce per upload |
| RSA key transport | RSA textbook modular exponentiation in blocks; 4-byte blocks for the deliberately weak test modulus |
| Digital signature | ElGamal signature over the SHA-256 digest |
| Integrity | SHA-256 digest comparison plus GCM authentication tag |
| Attack lab | Trial division, Extended Euclidean Algorithm and RSA key recovery |

## 5. Project structure

```text
SecureExam/
├── app.py
├── requirements.txt
├── README.md
├── .gitignore
├── templates/
│   ├── base.html
│   ├── landing.html
│   ├── auth.html
│   ├── dashboard.html
│   ├── attacker.html
│   ├── attack_result.html
│   └── error.html
├── static/
│   ├── style.css
│   └── app.js
└── instance/             # created automatically at first run
    ├── users.json
    └── papers/
```

## 6. Important demo notes and limitations

- This is an educational, local demonstration, not a production exam-delivery service.
- User records and private keys are stored locally in `instance/users.json` so the demo can operate without an external database. Do not use real credentials or real exam papers. The private-key storage is not a secure hardware-backed vault.
- The PDF brief asks to keep private keys with their users. For this local demo, keys are associated with their account and access is role-gated by the application; a production system should keep private keys client-side or in a managed key vault.
- The brief's RSA factorization exercise explicitly requires textbook RSA and four 4-byte blocks for the 48-bit test modulus. The app follows that teaching demonstration. Textbook RSA is not secure key transport for production; use RSA-OAEP in a real system.
- AES-GCM provides authenticated encryption. If ciphertext is changed, authentication fails before the document is released.
- ElGamal signatures here are implemented for coursework visibility. A production design should use a reviewed signature scheme and vetted cryptographic library.
- Miller–Rabin is probabilistic. The implementation uses multiple random rounds.
- The attacker's weak-key demonstration uses a separate generated weak RSA key and a sample plaintext so the attack is repeatable. The real-key attack uses only the controller's public modulus and stops at 60 seconds.
- The application stores encrypted paper bytes and cryptographic metadata. The plaintext is held in memory during upload and decryption; it is not written as a plaintext server file.
- This app does not implement email delivery, cloud hosting, account recovery, multi-factor authentication, or a production-grade authorization system.

## 7. Troubleshooting

**`ModuleNotFoundError: No module named 'Crypto'`**
Run `pip install -r requirements.txt` in the active virtual environment. The package name is `pycryptodome`, while its import namespace is `Crypto`.

**Port 5000 is already in use**
Stop the other process using port 5000, or change the final `app.run` line in `app.py` to `app.run(port=5001, debug=True)` and open port 5001.

**Key generation takes time**
RSA keys are generated from 1024-bit primes (2048-bit modulus) using Miller–Rabin. This is intentional and may take a few seconds on a normal laptop.

**A paper is marked Tampered**
Check whether the Attacker tamper demonstration was run. Also ensure you are opening the paper as the controller account it was sent to.

## 8. Suggested viva explanation

- **Confidentiality:** AES-GCM encrypts the document. RSA encrypts the AES key for the intended controller.
- **Integrity:** SHA-256 creates a digest. AES-GCM also authenticates the ciphertext. The controller compares the calculated digest with the signed digest.
- **Authenticity:** The teacher signs the digest with the ElGamal private key. The controller verifies it with the teacher's public key.
- **Performance:** RSA decryption uses the Chinese Remainder Theorem (CRT) to perform modular exponentiation modulo p and q before recombining.
- **Prime generation:** Miller–Rabin checks candidate primes. Large prime factors make naive factorization of the RSA modulus infeasible.
- **Attack demonstration:** The deliberately small RSA modulus can be factored; the real 2048-bit modulus cannot be factored by naive trial division within the demonstration time limit.

## 9. Assignment checklist

- [x] Three roles: Teacher, Exam Controller and Attacker
- [x] RSA key pair generation using custom Miller–Rabin
- [x] Teacher ElGamal key pair
- [x] Teacher upload and receiver selection
- [x] SHA-256 hash and ElGamal signature
- [x] Fresh AES key for every uploaded paper
- [x] RSA encryption of AES key
- [x] Encrypted paper storage
- [x] RSA decryption with CRT
- [x] AES decryption and integrity/signature verification
- [x] Verified / Tampered outcome
- [x] Attacker intercepted-values view
- [x] Separate weak 48-bit Test Controller account for the lab
- [x] Weak-key factorization and AES key recovery demonstration against the actual intercepted paper
- [x] Real-key trial-division attempt capped at 60 seconds
- [x] Responsive interface and this setup guide

The assignment separately requires a **20–30 page PDF report** with theory, system design, implementation screenshots, security evaluation and references. This ZIP contains the runnable application and README; prepare that report separately using screenshots from your own run.
