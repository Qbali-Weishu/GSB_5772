#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import sys

try:
    import passlib.hash
    HAS_PASSLIB = True
except ImportError:
    HAS_PASSLIB = False
    print("警告: passlib 未安装，尝试使用系统 crypt 模块")

try:
    import crypt
    HAS_CRYPT = True
except ImportError:
    HAS_CRYPT = False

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

base_dir = os.path.dirname(os.path.abspath(__file__))

def generate_sha512_hash(password, salt):
    if HAS_PASSLIB:
        try:
            return passlib.hash.sha512_crypt.hash(password, salt=salt)
        except Exception:
            pass
    
    if HAS_CRYPT:
        try:
            full_salt = f"$6${salt}"
            result = crypt.crypt(password, full_salt)
            if result and result != "*0" and result != "*1":
                return result
        except Exception:
            pass
    
    return None

def generate_md5_hash(password, salt):
    if HAS_PASSLIB:
        try:
            return passlib.hash.md5_crypt.hash(password, salt=salt)
        except Exception:
            pass
    
    if HAS_CRYPT:
        try:
            full_salt = f"$1${salt}"
            result = crypt.crypt(password, full_salt)
            if result and result != "*0" and result != "*1":
                return result
        except Exception:
            pass
    
    return None

def md4_hash(data):
    try:
        import hashlib
        h = hashlib.new('md4')
        h.update(data)
        return h.hexdigest()
    except (ValueError, ImportError):
        pass
    
    try:
        from Crypto.Hash import MD4
        h = MD4.new()
        h.update(data)
        return h.hexdigest()
    except ImportError:
        pass
    
    return None

def generate_ntlm_hash(password):
    password_utf16 = password.encode('utf-16-le')
    result = md4_hash(password_utf16)
    if result:
        return result.upper()
    return None

def create_shadow_file():
    shadow_lines = []
    shadow_lines.append("# 测试用 /etc/shadow 样本文件")
    shadow_lines.append("# 包含10个弱密码用户，密码都在字典文件中")
    shadow_lines.append("")
    
    for i, pwd in enumerate(weak_passwords):
        username = f"user{i+1}"
        salt = f"test{i+1:02d}"
        
        shadow_hash = generate_sha512_hash(pwd, salt)
        
        if shadow_hash:
            shadow_lines.append(f"# {username} 密码: {pwd}")
            shadow_lines.append(f"{username}:{shadow_hash}:19000:0:99999:7:::")
            shadow_lines.append("")
        else:
            print(f"警告: 无法为密码 '{pwd}' 生成 SHA-512 哈希")
    
    shadow_lines.append("# 锁定的账户，应该被跳过")
    shadow_lines.append("locked_user1:*:19000:0:99999:7:::")
    shadow_lines.append("locked_user2:!:19000:0:99999:7:::")
    shadow_lines.append("no_password::19000:0:99999:7:::")
    
    shadow_path = os.path.join(base_dir, "sample_shadow.txt")
    with open(shadow_path, 'w', encoding='utf-8') as f:
        f.write('\n'.join(shadow_lines) + '\n')
    
    print(f"已创建: {shadow_path}")
    return shadow_lines

def create_sam_file():
    sam_lines = []
    sam_lines.append("# 测试用 SAM 导出文件（pwdump 格式）")
    sam_lines.append("# 格式: 用户名:RID:LM哈希:NT哈希:::")
    sam_lines.append("")
    
    for i, pwd in enumerate(weak_passwords):
        username = f"admin{i+1}"
        rid = 1000 + i
        
        nt_hash = generate_ntlm_hash(pwd)
        
        if nt_hash:
            lm_hash = "AAD3B435B51404EEAAD3B435B51404EE"
            sam_lines.append(f"# {username} 密码: {pwd}")
            sam_lines.append(f"{username}:{rid}:{lm_hash}:{nt_hash}:::")
            sam_lines.append("")
        else:
            print(f"警告: 无法为密码 '{pwd}' 生成 NTLM 哈希，需要安装 pycryptodome 或使用支持 MD4 的 Python 版本")
    
    sam_path = os.path.join(base_dir, "sample_sam.txt")
    with open(sam_path, 'w', encoding='utf-8') as f:
        f.write('\n'.join(sam_lines) + '\n')
    
    print(f"已创建: {sam_path}")
    return sam_lines

def create_dictionary_file():
    dict_lines = []
    dict_lines.append("# 测试用字典文件")
    dict_lines.append("# 包含所有弱密码以及一些额外的干扰项")
    dict_lines.append("")
    
    for pwd in weak_passwords:
        dict_lines.append(pwd)
    
    extra_passwords = [
        "abc123",
        "111111",
        "dragon",
        "master",
        "login",
        "princess",
        "sunshine",
        "qwerty123",
        "password1",
        "12345678"
    ]
    
    for pwd in extra_passwords:
        dict_lines.append(pwd)
    
    dict_path = os.path.join(base_dir, "dictionary.txt")
    with open(dict_path, 'w', encoding='utf-8') as f:
        f.write('\n'.join(dict_lines) + '\n')
    
    print(f"已创建: {dict_path}")
    return dict_lines

def main():
    print("=" * 60)
    print("创建测试文件")
    print("=" * 60)
    print()
    
    print("可用库:")
    print(f"  passlib: {'是' if HAS_PASSLIB else '否'}")
    print(f"  crypt: {'是' if HAS_CRYPT else '否'}")
    print()
    
    print("创建字典文件...")
    create_dictionary_file()
    print()
    
    print("创建 shadow 样本文件...")
    create_shadow_file()
    print()
    
    print("创建 SAM 样本文件...")
    create_sam_file()
    print()
    
    print("=" * 60)
    print("测试密码列表（应该被全部破解）:")
    print("=" * 60)
    for i, pwd in enumerate(weak_passwords, 1):
        print(f"  {i}. {pwd}")
    print()
    
    print("提示: 运行以下命令测试工具:")
    print(f"  python3 hash_cracker.py --system linux --hash-file sample_shadow.txt --dictionary dictionary.txt --algorithm sha512crypt --threads 4")
    print()

if __name__ == '__main__':
    main()
