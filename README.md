# filecrypt — Password‑based File Encryption (AES‑GCM)

> **You & your files — as private as your crush’s DMs** 💥
>
> A tiny repo for encrypting / decrypting files with a password. Built for quick `git clone` & run — strong enough security if you use a solid password.

---

## 🔥 Features

- AES‑GCM (encryption + authentication) — wrong password or tampered file = instant fail.
- Derive key from password using PBKDF2 (default) — no plain password storage.
- Streaming I/O (no full file in RAM) — works fine for large files.
- Stores `salt`, `nonce`, `tag` in the file (standard practice) — doesn’t leak the key.

> Want stronger? You can swap to Argon2id / ChaCha20‑Poly1305 / pepper — see **Advanced Options**.

---

## 📥 Download

- Latest release: [filecrypt.exe](https://github.com/0xChanh/filecrypt/releases/download/v1.0.0/filecrypt.exe)
- Or browse all releases: [Releases page](https://github.com/0xChanh/filecrypt/releases/)

---

## 🚀 Quickstart

1. Clone the repo:

```bash
git clone <repo-url>
cd filecrypt
```

2. Install dependency:

```bash
pip install cryptography
```

3. Encrypt:

```bash
python filecrypt.py -e -i secret.zip -o secret.zip.enc
# prompts for password (hidden input)
```

4. Decrypt:

```bash
python filecrypt.py -d -i secret.zip.enc -o secret.zip
# only works with correct password
```

> **Note:** Avoid passing `-p` password via CLI — it leaks in shell history.

---

## 🧠 File format

```
[MAGIC: 8 bytes] [SALT: 16 bytes] [NONCE: 12 bytes] [CIPHERTEXT: ...] [TAG: 16 bytes]
```

- `MAGIC` = quick check for valid file.
- `salt` + `nonce` being public is fine.
- `tag` ensures integrity & password check.

---

## ⚠️ Security notes

- **Weak password = weak security.** Offline brute‑force is possible. Use long random passphrases (≥ 16–24 chars) or multi‑word passphrases.
- **PBKDF2 (200k iters)** is OK but GPUs can speed it up. For GPU/ASIC adversaries, switch to Argon2/scrypt.
- **Don’t type passwords on compromised machines.**
- **Backup originals** before experimenting.

**Password tips:**

- Use 4–6 random words (from \~2048 wordlist) or 20+ random chars.
- Aim for **≥ 80 bits entropy**.

---

## 🛠️ Advanced Options

- **Argon2id** instead of PBKDF2 (memory‑hard, better against GPU attacks) — install `argon2-cffi` and tweak `derive_key()`.
- **Pepper**: small secret (not stored in file) combined with password before key derivation.
- **ChaCha20‑Poly1305** instead of AES — great performance on CPUs without AES acceleration.
- **Encrypt file names / metadata** if you need extra cover.

---

## 🧪 Debugging

- If decryption says `InvalidTag` → wrong password or tampered file.
- Script attempts to **delete partial outputs** on failure — but test on copies first.

---

## 📦 Contribution & roadmap

- Ideas: Argon2 support, filename encryption, GUI, installer builds. Open a PR or push — I’ll review quick.
- Future `filecrypt-ng`: Argon2id + ChaCha20‑Poly1305 with tunable memory.

---
