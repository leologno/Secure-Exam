# SecureExam — Project Report Preparation Guide

This guide maps the supplied assignment brief to a 20–30 page report. Replace bracketed prompts with your own details and insert screenshots from your local demonstration. Do not present expected outcomes as observed results until you have run the application.

## Suggested cover page
- SecureExam: Secure Examination Question Paper Transmission System
- Course: Cryptography Lab
- Student name, ID, section, instructor, department and submission date

## Suggested report structure (20–30 pages)

1. **Abstract (½–1 page)** — Summarize the confidentiality, integrity, authenticity and attacker-evaluation goals.
2. **Introduction and problem statement (1–2 pages)** — Explain the risk of sharing question papers through ordinary email or removable drives.
3. **Objectives and scope (1 page)** — List the four assignment tasks and the demo's boundaries.
4. **Cryptographic background (4–6 pages)**
   - AES-GCM and symmetric encryption.
   - RSA public-key encryption and key transport.
   - Fermat primality concept and Miller–Rabin probable-prime testing.
   - Chinese Remainder Theorem (CRT) for faster RSA private operations.
   - ElGamal digital signatures.
   - SHA-256 hashing and integrity checking.
5. **System requirements and architecture (2–3 pages)** — Describe the Teacher, Exam Controller and Attacker roles; include a workflow diagram based on pages 3–4 of the assignment PDF.
6. **Implementation details (4–6 pages)** — Explain registration and key generation, upload pipeline, controller verification, storage format, and attack lab. Include screenshots of the relevant screens.
7. **Security evaluation (3–4 pages)** — Document the actual weak-key test: modulus size, p, q, d, recovered AES key, decrypted paper and measured time. Then document the actual 2048-bit-key attempt and its 60-second stopping condition.
8. **Test cases and results (1–2 pages)** — Include valid paper, modified ciphertext, invalid signature/hash, weak RSA factorization and real-key timeout.
9. **Limitations and future improvements (1 page)** — Discuss local demo storage, key custody, textbook RSA in the deliberately weak lab, and production hardening.
10. **Conclusion (½–1 page)** — Summarize what the demonstration establishes.
11. **References (1 page)** — Cite course notes and authoritative algorithm specifications/documentation used.

## Screenshots to capture

- Registration form and successful key-generation notice for Teacher and Controller.
- Teacher upload form and cryptographic trace.
- Controller inbox showing a Verified paper.
- Tampered-paper verification result after using the Attacker's Tamper action.
- Attacker intercepted packet details.
- Weak-key attack result with p, q, d, AES key and recovered paper.
- Real-key attack result after the 60-second limit.

## Suggested test-case table

| Test | Action | Expected result |
|---|---|---|
| Valid transmission | Teacher sends to normal controller | AES-GCM decrypts; SHA-256 and ElGamal checks pass |
| Ciphertext modification | Attacker uses Tamper | Authentication fails; paper is marked Tampered |
| Weak RSA modulus | Send to Test Controller | Trial division factors n and recovers the AES key |
| Real RSA modulus | Send to normal Controller | Trial division does not factor n within 60 seconds |
| Unauthorized access | Open another role's protected route | Access is denied |

## Important reporting rule

Use the values and timings shown by your own run. The weak test uses randomly generated 24-bit prime factors, so p, q, d and timing will differ between runs. Include the actual application screenshots rather than illustrative placeholders.
