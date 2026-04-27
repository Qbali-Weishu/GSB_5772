#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import crypt
import hashlib

weak_passwords = [
    "admin",
    "password",
    "123456",
    "root",
    "test",
    "qwerty",
    "123456789",
    "letmein",
    "welcome",
    "monkey"
]

print("=== Linux /etc/shadow 格式 (SHA-512 Crypt) ===")
print()
print("用户名:密码哈希")
print("-" * 80)

for i, pwd in enumerate(weak_passwords):
    username = f"user{i+1}"
    salt = f"$6$salt{i+1:02d}"
    shadow_hash = crypt.crypt(pwd, salt)
    print(f"{username}:{shadow_hash}:19000:0:99999:7:::")
    print(f"# 密码: {pwd}")

print()
print("=" * 80)
print()

print("=== Windows SAM 导出格式 (NTLM/MD4) ===")
print()
print("用户名:RID:LM哈希:NT哈希:::")
print("-" * 80)

for i, pwd in enumerate(weak_passwords):
    username = f"admin{i+1}"
    rid = 1000 + i
    password_utf16 = pwd.encode('utf-16-le')
    md4 = hashlib.new('md4')
    md4.update(password_utf16)
    nt_hash = md4.hexdigest().upper()
    lm_hash = "AAD3B435B51404EEAAD3B435B51404EE"
    print(f"{username}:{rid}:{lm_hash}:{nt_hash}:::")
    print(f"# 密码: {pwd}")

print()
print("=" * 80)
print()
print("=== 对应的字典文件内容 ===")
for pwd in weak_passwords:
    print(pwd)
