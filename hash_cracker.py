#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import argparse
import hashlib
import threading
import queue
import sys
import os
import json
import re
from concurrent.futures import ThreadPoolExecutor, as_completed

try:
    import crypt
    HAS_CRYPT = True
except ImportError:
    HAS_CRYPT = False

try:
    import passlib.hash
    HAS_PASSLIB = True
except ImportError:
    HAS_PASSLIB = False


class HashParser:
    @staticmethod
    def parse_shadow_file(file_path):
        users = []
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                parts = line.split(':')
                if len(parts) >= 2:
                    username = parts[0]
                    hash_value = parts[1]
                    if hash_value not in ['*', '!', 'x', '']:
                        users.append((username, hash_value))
        return users

    @staticmethod
    def parse_sam_file(file_path):
        users = []
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                match = re.match(r'^([^:]+):(\d+):([a-fA-F0-9]{32}):([a-fA-F0-9]{32}):::$', line)
                if match:
                    username = match.group(1)
                    lm_hash = match.group(3)
                    nt_hash = match.group(4)
                    if nt_hash and nt_hash != '00000000000000000000000000000000':
                        users.append((username, nt_hash.lower()))
                    elif lm_hash and lm_hash != '00000000000000000000000000000000':
                        users.append((username, lm_hash.lower()))
        return users


class HashCracker:
    def __init__(self, algorithm, verbose=False):
        self.algorithm = algorithm.lower()
        self.verbose = verbose
        self.found_count = 0
        self.total_count = 0
        self.lock = threading.Lock()

    def compute_ntlm_hash(self, password):
        try:
            password_utf16 = password.encode('utf-16-le')
            md4 = hashlib.new('md4')
            md4.update(password_utf16)
            return md4.hexdigest().lower()
        except Exception:
            return None

    def compute_sha512_crypt(self, password, salt):
        if HAS_CRYPT:
            try:
                full_hash = crypt.crypt(password, salt)
                if full_hash:
                    return full_hash
            except Exception:
                pass
        
        if HAS_PASSLIB:
            try:
                salt_parts = salt.split('$')
                if len(salt_parts) >= 3:
                    rounds = None
                    salt_value = salt_parts[2]
                    if salt_value.startswith('rounds='):
                        rounds_match = re.match(r'rounds=(\d+)', salt_value)
                        if rounds_match:
                            rounds = int(rounds_match.group(1))
                            if len(salt_parts) >= 4:
                                salt_value = salt_parts[3]
                    return passlib.hash.sha512_crypt.hash(password, salt=salt_value, rounds=rounds)
            except Exception:
                pass
        
        return None

    def compute_sha256_crypt(self, password, salt):
        if HAS_CRYPT:
            try:
                full_hash = crypt.crypt(password, salt)
                if full_hash:
                    return full_hash
            except Exception:
                pass
        
        if HAS_PASSLIB:
            try:
                salt_parts = salt.split('$')
                if len(salt_parts) >= 3:
                    rounds = None
                    salt_value = salt_parts[2]
                    if salt_value.startswith('rounds='):
                        rounds_match = re.match(r'rounds=(\d+)', salt_value)
                        if rounds_match:
                            rounds = int(rounds_match.group(1))
                            if len(salt_parts) >= 4:
                                salt_value = salt_parts[3]
                    return passlib.hash.sha256_crypt.hash(password, salt=salt_value, rounds=rounds)
            except Exception:
                pass
        
        return None

    def compute_md5_crypt(self, password, salt):
        if HAS_CRYPT:
            try:
                full_hash = crypt.crypt(password, salt)
                if full_hash:
                    return full_hash
            except Exception:
                pass
        
        if HAS_PASSLIB:
            try:
                salt_parts = salt.split('$')
                if len(salt_parts) >= 3:
                    salt_value = salt_parts[2]
                    return passlib.hash.md5_crypt.hash(password, salt=salt_value)
            except Exception:
                pass
        
        return None

    def verify_ntlm(self, password, target_hash):
        computed = self.compute_ntlm_hash(password)
        return computed == target_hash.lower() if computed else False

    def verify_sha512_crypt(self, password, target_hash):
        if HAS_PASSLIB:
            try:
                if passlib.hash.sha512_crypt.verify(password, target_hash):
                    return True
            except Exception:
                pass
        
        if HAS_CRYPT:
            try:
                computed = crypt.crypt(password, target_hash)
                if computed == target_hash:
                    return True
            except Exception:
                pass
        
        return False

    def verify_sha256_crypt(self, password, target_hash):
        if HAS_PASSLIB:
            try:
                if passlib.hash.sha256_crypt.verify(password, target_hash):
                    return True
            except Exception:
                pass
        
        if HAS_CRYPT:
            try:
                computed = crypt.crypt(password, target_hash)
                if computed == target_hash:
                    return True
            except Exception:
                pass
        
        return False

    def verify_md5_crypt(self, password, target_hash):
        if HAS_PASSLIB:
            try:
                if passlib.hash.md5_crypt.verify(password, target_hash):
                    return True
            except Exception:
                pass
        
        if HAS_CRYPT:
            try:
                computed = crypt.crypt(password, target_hash)
                if computed == target_hash:
                    return True
            except Exception:
                pass
        
        return False

    def verify_hash(self, password, target_hash):
        if self.algorithm == 'ntlm':
            return self.verify_ntlm(password, target_hash)
        elif self.algorithm == 'sha512crypt':
            return self.verify_sha512_crypt(password, target_hash)
        elif self.algorithm == 'sha256crypt':
            return self.verify_sha256_crypt(password, target_hash)
        elif self.algorithm == 'md5crypt':
            return self.verify_md5_crypt(password, target_hash)
        return False

    def crack_single_user(self, username, target_hash, dictionary_iter, stop_event):
        for password in dictionary_iter:
            if stop_event.is_set():
                return None
            if self.verify_hash(password, target_hash):
                return (username, password)
        return None


class Worker(threading.Thread):
    def __init__(self, cracker, password_queue, users, result_queue, stop_event, verbose=False):
        super().__init__()
        self.cracker = cracker
        self.password_queue = password_queue
        self.users = users
        self.result_queue = result_queue
        self.stop_event = stop_event
        self.verbose = verbose

    def run(self):
        while not self.stop_event.is_set():
            try:
                password = self.password_queue.get(timeout=1)
            except queue.Empty:
                continue
            
            if password is None:
                self.password_queue.task_done()
                break
            
            for username, target_hash in self.users:
                if self.stop_event.is_set():
                    break
                
                if self.cracker.verify_hash(password, target_hash):
                    self.result_queue.put((username, password, target_hash))
            
            self.password_queue.task_done()


def load_dictionary(file_path):
    passwords = []
    with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
        for line in f:
            password = line.rstrip('\n\r')
            if password:
                passwords.append(password)
    return passwords


def main():
    parser = argparse.ArgumentParser(description='密码哈希离线碰撞工具 - 用于安全审计评估弱密码比例')
    
    parser.add_argument('--system', required=True, choices=['windows', 'linux'], help='目标系统类型')
    parser.add_argument('--hash-file', required=True, help='哈希文件路径')
    parser.add_argument('--dictionary', required=True, help='字典文件路径')
    parser.add_argument('--algorithm', required=True, 
                       choices=['ntlm', 'sha512crypt', 'sha256crypt', 'md5crypt'],
                       help='哈希算法')
    parser.add_argument('--threads', type=int, default=4, help='并行线程数')
    parser.add_argument('--verbose', action='store_true', help='显示详细进度信息')
    
    args = parser.parse_args()
    
    if args.verbose:
        print(f"[*] 系统类型: {args.system}")
        print(f"[*] 哈希文件: {args.hash_file}")
        print(f"[*] 字典文件: {args.dictionary}")
        print(f"[*] 哈希算法: {args.algorithm}")
        print(f"[*] 线程数: {args.threads}")
        print()
    
    if not os.path.exists(args.hash_file):
        print(f"[!] 错误: 哈希文件不存在: {args.hash_file}")
        sys.exit(1)
    
    if not os.path.exists(args.dictionary):
        print(f"[!] 错误: 字典文件不存在: {args.dictionary}")
        sys.exit(1)
    
    users = []
    if args.system == 'linux':
        users = HashParser.parse_shadow_file(args.hash_file)
    elif args.system == 'windows':
        users = HashParser.parse_sam_file(args.hash_file)
    
    if not users:
        print("[!] 未找到有效的哈希条目")
        sys.exit(0)
    
    if args.verbose:
        print(f"[*] 加载了 {len(users)} 个用户哈希")
        for username, hash_val in users:
            display_hash = hash_val[:32] + "..." if len(hash_val) > 32 else hash_val
            print(f"    - {username}: {display_hash}")
        print()
    
    if args.verbose:
        print("[*] 加载字典中...")
    passwords = load_dictionary(args.dictionary)
    
    if not passwords:
        print("[!] 字典文件为空")
        sys.exit(0)
    
    if args.verbose:
        print(f"[*] 加载了 {len(passwords)} 个密码候选")
        print("[*] 开始碰撞...")
        print()
    
    cracker = HashCracker(args.algorithm, args.verbose)
    found_credentials = {}
    cracked_users = set()
    
    password_queue = queue.Queue()
    result_queue = queue.Queue()
    stop_event = threading.Event()
    
    workers = []
    for _ in range(args.threads):
        worker = Worker(cracker, password_queue, users, result_queue, stop_event, args.verbose)
        worker.start()
        workers.append(worker)
    
    for password in passwords:
        if stop_event.is_set():
            break
        password_queue.put(password)
    
    for _ in range(args.threads):
        password_queue.put(None)
    
    total_passwords = len(passwords)
    processed = 0
    last_report = 0
    
    while any(w.is_alive() for w in workers):
        try:
            while not result_queue.empty():
                username, password, target_hash = result_queue.get_nowait()
                if username not in cracked_users:
                    cracked_users.add(username)
                    found_credentials[username] = password
                    print(f"[+] 找到密码: {username}:{password}")
        except queue.Empty:
            pass
        
        if args.verbose:
            current_processed = total_passwords - password_queue.qsize()
            if current_processed >= last_report + 10000 or current_processed >= total_passwords:
                progress = (current_processed / total_passwords) * 100
                print(f"[*] 进度: {current_processed}/{total_passwords} ({progress:.1f}%) - 已破解: {len(found_credentials)}/{len(users)}")
                last_report = current_processed
        
        for worker in workers:
            worker.join(timeout=0.1)
    
    while not result_queue.empty():
        try:
            username, password, target_hash = result_queue.get_nowait()
            if username not in cracked_users:
                cracked_users.add(username)
                found_credentials[username] = password
                print(f"[+] 找到密码: {username}:{password}")
        except queue.Empty:
            break
    
    print()
    print("=" * 50)
    print("碰撞完成")
    print("=" * 50)
    print(f"总用户数: {len(users)}")
    print(f"已破解: {len(found_credentials)}")
    print(f"弱密码比例: {(len(found_credentials) / len(users) * 100) if users else 0:.2f}%")
    print()
    
    if found_credentials:
        print("已破解的凭据:")
        for username, password in found_credentials.items():
            print(f"  {username}:{password}")
    else:
        print("未找到任何匹配的密码")


if __name__ == '__main__':
    main()
