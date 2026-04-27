#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import passlib.hash

output_lines = []
output_lines.append("# 测试无效哈希警告")
output_lines.append("# 包含有效和无效的哈希")
output_lines.append("")

output_lines.append("# 有效哈希 - valid1 密码: admin")
hash1 = passlib.hash.sha512_crypt.hash('admin', salt='saltA')
output_lines.append(f"valid1:{hash1}")
output_lines.append("")

output_lines.append("# 无效哈希 - 无法识别的格式")
output_lines.append("invalid1:this_is_not_a_valid_hash_format")
output_lines.append("")

output_lines.append("# 另一个无效哈希")
output_lines.append("invalid2:abc123xyz")
output_lines.append("")

output_lines.append("# 有效哈希 - valid2 密码: password")
hash2 = passlib.hash.sha512_crypt.hash('password', salt='saltB')
output_lines.append(f"valid2:{hash2}")
output_lines.append("")

output_lines.append("# 锁定账户 - 应该跳过")
output_lines.append("locked:*:19000:0:99999:7:::")
output_lines.append("disabled:!:19000:0:99999:7:::")

with open("test_mixed_hashes.txt", "w", encoding="utf-8") as f:
    f.write("\n".join(output_lines) + "\n")

print("已创建 test_mixed_hashes.txt")
print()
print("测试命令:")
print("  python3 hash_cracker.py --system auto --hash-file test_mixed_hashes.txt --dictionary dictionary.txt")
