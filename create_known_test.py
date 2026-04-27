#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import passlib.hash

passwords = [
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

output_lines = []
output_lines.append("# 测试用已知密码哈希文件")
output_lines.append("# 所有密码都在 dictionary.txt 中")
output_lines.append("")

for i, pwd in enumerate(passwords, 1):
    username = f"testuser{i}"
    salt = f"known{i:02d}"
    
    hash_val = passlib.hash.sha512_crypt.hash(pwd, salt=salt)
    
    output_lines.append(f"# {username}: 密码 = {pwd}")
    output_lines.append(f"{username}:{hash_val}")
    output_lines.append("")

output_lines.append("# 混合格式测试: shadow格式")
output_lines.append("mixed_shadow:$6$rounds=656000$mixed$ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789:19000:0:99999:7:::")
output_lines.append("")
output_lines.append("# 锁定账户 (应该跳过)")
output_lines.append("locked:*:19000:0:99999:7:::")
output_lines.append("disabled:!:19000:0:99999:7:::")

with open("test_known_hashes.txt", "w", encoding="utf-8") as f:
    f.write("\n".join(output_lines) + "\n")

print("已创建 test_known_hashes.txt")
print()
print("测试命令:")
print("  python3 hash_cracker.py --hash-file test_known_hashes.txt --dictionary dictionary.txt --verbose")
