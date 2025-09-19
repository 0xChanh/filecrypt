#!/usr/bin/env python3
"""
filecrypt.py
Encrypt/decrypt files with password-derived key (PBKDF2 + AES-GCM).
Usage:
  python filecrypt.py -e -i in -o out
  python filecrypt.py -d -i in -o out
"""

import os
import argparse
import getpass
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from cryptography.exceptions import InvalidTag

MAGIC = b"ENCFv1.0"            # 8 bytes header marker
SALT_SIZE = 16
NONCE_SIZE = 12               # recommended for GCM
TAG_SIZE = 16                 # GCM tag size
KEY_LEN = 32                 # AES-256
KDF_ITERS = 200_000
CHUNK = 64 * 1024            # 64 KiB streaming

def derive_key(password: bytes, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_LEN,
        salt=salt,
        iterations=KDF_ITERS,
        backend=default_backend()
    )
    return kdf.derive(password)

def encrypt_file(in_path: str, out_path: str, password: str):
    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    key = derive_key(password.encode("utf-8"), salt)

    encryptor = Cipher(
        algorithms.AES(key),
        modes.GCM(nonce),
        backend=default_backend()
    ).encryptor()

    with open(in_path, "rb") as fin, open(out_path, "wb") as fout:
        # write header (magic + salt + nonce)
        fout.write(MAGIC)
        fout.write(salt)
        fout.write(nonce)

        # stream encrypt
        while True:
            chunk = fin.read(CHUNK)
            if not chunk:
                break
            ct = encryptor.update(chunk)
            if ct:
                fout.write(ct)
        encryptor.finalize()
        tag = encryptor.tag
        # write tag at end (fixed-size trailer)
        fout.write(tag)

def decrypt_file(in_path: str, out_path: str, password: str):
    filesize = os.path.getsize(in_path)
    header_len = len(MAGIC) + SALT_SIZE + NONCE_SIZE
    if filesize < header_len + TAG_SIZE:
        raise ValueError("File too small or not a valid encrypted file.")

    with open(in_path, "rb") as fin:
        magic = fin.read(len(MAGIC))
        if magic != MAGIC:
            raise ValueError("Not a supported encrypted file (magic mismatch).")

        salt = fin.read(SALT_SIZE)
        nonce = fin.read(NONCE_SIZE)

        # read tag from file end
        with open(in_path, "rb") as ftagfile:
            ftagfile.seek(filesize - TAG_SIZE)
            tag = ftagfile.read(TAG_SIZE)

        key = derive_key(password.encode("utf-8"), salt)

        # create decryptor with nonce + tag
        decryptor = Cipher(
            algorithms.AES(key),
            modes.GCM(nonce, tag),
            backend=default_backend()
        ).decryptor()

        # ciphertext length = total - header - tag
        ct_len = filesize - header_len - TAG_SIZE
        fin.seek(header_len)
        remaining = ct_len

        with open(out_path, "wb") as fout:
            while remaining > 0:
                toread = CHUNK if remaining > CHUNK else remaining
                chunk = fin.read(toread)
                if not chunk:
                    break
                pt = decryptor.update(chunk)
                if pt:
                    fout.write(pt)
                remaining -= len(chunk)
            try:
                decryptor.finalize()
            except InvalidTag:
                # bad password or tampered file
                # remove partial output for safety
                fout.close()
                try:
                    os.remove(out_path)
                except Exception:
                    pass
                raise InvalidTag("Decryption failed: bad password or file corrupted")

def parse_args():
    p = argparse.ArgumentParser(description="Encrypt/decrypt files with password (AES-GCM).")
    group = p.add_mutually_exclusive_group(required=True)
    group.add_argument("-e", "--encrypt", action="store_true", help="encrypt")
    group.add_argument("-d", "--decrypt", action="store_true", help="decrypt")
    p.add_argument("-i", "--input", required=True, help="input file")
    p.add_argument("-o", "--output", required=True, help="output file")
    p.add_argument("-p", "--password", help="password (optional; will prompt if omitted)")
    return p.parse_args()

def main():
    args = parse_args()
    if args.password:
        pwd = args.password
    else:
        pwd = getpass.getpass("Password: ")

    try:
        if args.encrypt:
            encrypt_file(args.input, args.output, pwd)
            print("Đã mã hoá ->", args.output)
        else:
            decrypt_file(args.input, args.output, pwd)
            print("Đã giải mã ->", args.output)
    except InvalidTag:
        print("Lỗi: mật khẩu sai hoặc file đã bị sửa (Invalid authentication tag).")
    except Exception as e:
        print("Lỗi:", e)

if __name__ == "__main__":
    main()
