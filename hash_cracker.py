#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import argparse
import hashlib
import threading
import queue
import sys
import os
import re
import struct
import warnings
from typing import Dict, List, Tuple, Optional, Set
from dataclasses import dataclass
from collections import defaultdict

warnings.filterwarnings('ignore', category=DeprecationWarning)

HAS_CRYPTO = False
HAS_PASSLIB = False
MD4_AVAILABLE = False

try:
    from Crypto.Hash import MD4
    HAS_CRYPTO = True
    MD4_AVAILABLE = True
except ImportError:
    pass

try:
    import passlib.hash
    HAS_PASSLIB = True
except ImportError:
    pass

try:
    import crypt
    HAS_CRYPT_AVAILABLE = True
except ImportError:
    HAS_CRYPT_AVAILABLE = False


def md4_hash(data: bytes) -> Optional[str]:
    if MD4_AVAILABLE:
        try:
            h = MD4.new()
            h.update(data)
            return h.hexdigest()
        except Exception:
            pass
    
    try:
        h = hashlib.new('md4')
        h.update(data)
        return h.hexdigest()
    except (ValueError, ImportError):
        pass
    
    return None


@dataclass
class HashEntry:
    username: str
    hash_value: str
    algorithm: str
    salt: Optional[str] = None
    raw_hash: Optional[str] = None


class HashDetector:
    @staticmethod
    def detect_algorithm(hash_str: str) -> Tuple[str, Optional[str]]:
        if not hash_str:
            return ("unknown", None)
        
        if re.match(r'^[a-fA-F0-9]{32}$', hash_str):
            return ("ntlm", None)
        
        if hash_str.startswith("$6$"):
            salt = HashDetector._extract_crypt_salt(hash_str)
            return ("sha512crypt", salt)
        
        if hash_str.startswith("$5$"):
            salt = HashDetector._extract_crypt_salt(hash_str)
            return ("sha256crypt", salt)
        
        if hash_str.startswith("$1$"):
            salt = HashDetector._extract_crypt_salt(hash_str)
            return ("md5crypt", salt)
        
        if hash_str.startswith("$y$") or hash_str.startswith("$7$"):
            return ("yescrypt", None)
        
        if re.match(r'^[a-fA-F0-9]{40}$', hash_str):
            return ("sha1", None)
        
        if re.match(r'^[a-fA-F0-9]{64}$', hash_str):
            return ("sha256", None)
        
        if re.match(r'^[a-fA-F0-9]{128}$', hash_str):
            return ("sha512", None)
        
        return ("unknown", None)
    
    @staticmethod
    def _extract_crypt_salt(hash_str: str) -> str:
        parts = hash_str.split('$')
        if len(parts) >= 4:
            if 'rounds=' in parts[2]:
                if len(parts) >= 5:
                    return '$'.join(parts[:4])
            return '$'.join(parts[:3])
        return hash_str


class UniversalHashParser:
    @staticmethod
    def parse_file(file_path: str) -> List[HashEntry]:
        entries = []
        seen_hashes = set()
        
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                
                entry = UniversalHashParser._parse_line(line)
                if entry:
                    hash_key = (entry.username, entry.hash_value)
                    if hash_key not in seen_hashes:
                        seen_hashes.add(hash_key)
                        entries.append(entry)
        
        return entries
    
    @staticmethod
    def _parse_line(line: str) -> Optional[HashEntry]:
        pwdump_match = re.match(
            r'^([^:]+):(\d+):([a-fA-F0-9]{32}):([a-fA-F0-9]{32}):::$', 
            line
        )
        if pwdump_match:
            username = pwdump_match.group(1)
            nt_hash = pwdump_match.group(4)
            lm_hash = pwdump_match.group(3)
            
            if nt_hash and nt_hash != '00000000000000000000000000000000':
                return HashEntry(
                    username=username,
                    hash_value=nt_hash.lower(),
                    algorithm="ntlm",
                    salt=None
                )
            elif lm_hash and lm_hash != '00000000000000000000000000000000':
                return HashEntry(
                    username=username,
                    hash_value=lm_hash.lower(),
                    algorithm="ntlm",
                    salt=None
                )
        
        shadow_parts = line.split(':')
        if len(shadow_parts) >= 2:
            username = shadow_parts[0]
            hash_part = shadow_parts[1]
            
            if hash_part in ['*', '!', 'x', '']:
                return None
            
            algorithm, salt = HashDetector.detect_algorithm(hash_part)
            if algorithm != "unknown":
                return HashEntry(
                    username=username,
                    hash_value=hash_part,
                    algorithm=algorithm,
                    salt=salt
                )
        
        user_hash_match = re.match(r'^([^:]+):(.+)$', line)
        if user_hash_match:
            username = user_hash_match.group(1)
            hash_value = user_hash_match.group(2)
            algorithm, salt = HashDetector.detect_algorithm(hash_value)
            
            return HashEntry(
                username=username,
                hash_value=hash_value,
                algorithm=algorithm,
                salt=salt
            )
        
        algorithm, salt = HashDetector.detect_algorithm(line)
        if algorithm != "unknown":
            return HashEntry(
                username=f"user_{len(line[:8])}",
                hash_value=line,
                algorithm=algorithm,
                salt=salt
            )
        
        return None


class OptimizedHashCracker:
    def __init__(self, verbose: bool = False):
        self.verbose = verbose
        self._check_availability()
    
    def _check_availability(self):
        self.availability = {
            'ntlm': MD4_AVAILABLE,
            'sha512crypt': HAS_PASSLIB or HAS_CRYPT_AVAILABLE,
            'sha256crypt': HAS_PASSLIB or HAS_CRYPT_AVAILABLE,
            'md5crypt': HAS_PASSLIB or HAS_CRYPT_AVAILABLE,
        }
        
        if self.verbose:
            print("[*] 可用的哈希算法:")
            for algo, available in self.availability.items():
                status = "✓ 可用" if available else "✗ 不可用"
                print(f"    - {algo}: {status}")
            print()
    
    def get_missing_deps_message(self, algorithm: str) -> str:
        messages = {
            'ntlm': "需要安装 pycryptodome: pip install pycryptodome",
            'sha512crypt': "需要安装 passlib: pip install passlib",
            'sha256crypt': "需要安装 passlib: pip install passlib",
            'md5crypt': "需要安装 passlib: pip install passlib",
        }
        return messages.get(algorithm, "未知算法")
    
    def compute_ntlm_hash(self, password: str) -> Optional[str]:
        try:
            password_utf16 = password.encode('utf-16-le')
            return md4_hash(password_utf16)
        except Exception:
            return None
    
    def verify_ntlm_batch(self, password: str, target_hashes: List[Tuple[str, str]]) -> List[Tuple[str, str]]:
        computed = self.compute_ntlm_hash(password)
        if not computed:
            return []
        
        computed_lower = computed.lower()
        results = []
        for username, target_hash in target_hashes:
            if target_hash.lower() == computed_lower:
                results.append((username, password))
        return results
    
    def verify_sha512_crypt(self, password: str, target_hash: str) -> bool:
        if HAS_PASSLIB:
            try:
                if passlib.hash.sha512_crypt.verify(password, target_hash):
                    return True
            except Exception:
                pass
        
        if HAS_CRYPT_AVAILABLE:
            try:
                computed = crypt.crypt(password, target_hash)
                if computed == target_hash:
                    return True
            except Exception:
                pass
        
        return False
    
    def verify_sha256_crypt(self, password: str, target_hash: str) -> bool:
        if HAS_PASSLIB:
            try:
                if passlib.hash.sha256_crypt.verify(password, target_hash):
                    return True
            except Exception:
                pass
        
        if HAS_CRYPT_AVAILABLE:
            try:
                computed = crypt.crypt(password, target_hash)
                if computed == target_hash:
                    return True
            except Exception:
                pass
        
        return False
    
    def verify_md5_crypt(self, password: str, target_hash: str) -> bool:
        if HAS_PASSLIB:
            try:
                if passlib.hash.md5_crypt.verify(password, target_hash):
                    return True
            except Exception:
                pass
        
        if HAS_CRYPT_AVAILABLE:
            try:
                computed = crypt.crypt(password, target_hash)
                if computed == target_hash:
                    return True
            except Exception:
                pass
        
        return False
    
    def verify_hash(self, password: str, entry: HashEntry) -> bool:
        if entry.algorithm == 'ntlm':
            computed = self.compute_ntlm_hash(password)
            return computed == entry.hash_value.lower() if computed else False
        elif entry.algorithm == 'sha512crypt':
            return self.verify_sha512_crypt(password, entry.hash_value)
        elif entry.algorithm == 'sha256crypt':
            return self.verify_sha256_crypt(password, entry.hash_value)
        elif entry.algorithm == 'md5crypt':
            return self.verify_md5_crypt(password, entry.hash_value)
        return False


class SaltGroupedCracker:
    def __init__(self, entries: List[HashEntry], verbose: bool = False):
        self.entries = entries
        self.verbose = verbose
        self.cracker = OptimizedHashCracker(verbose=verbose)
        
        self.ntlm_entries: List[Tuple[str, str]] = []
        self.sha512_groups: Dict[str, List[Tuple[str, str]]] = defaultdict(list)
        self.sha256_groups: Dict[str, List[Tuple[str, str]]] = defaultdict(list)
        self.md5_groups: Dict[str, List[Tuple[str, str]]] = defaultdict(list)
        
        self._group_entries()
    
    def _group_entries(self):
        for entry in self.entries:
            if entry.algorithm == 'ntlm':
                self.ntlm_entries.append((entry.username, entry.hash_value))
            elif entry.algorithm == 'sha512crypt':
                salt = entry.salt or HashDetector._extract_crypt_salt(entry.hash_value)
                self.sha512_groups[salt].append((entry.username, entry.hash_value))
            elif entry.algorithm == 'sha256crypt':
                salt = entry.salt or HashDetector._extract_crypt_salt(entry.hash_value)
                self.sha256_groups[salt].append((entry.username, entry.hash_value))
            elif entry.algorithm == 'md5crypt':
                salt = entry.salt or HashDetector._extract_crypt_salt(entry.hash_value)
                self.md5_groups[salt].append((entry.username, entry.hash_value))
        
        if self.verbose:
            print("[*] 哈希分组统计:")
            if self.ntlm_entries:
                print(f"    - NTLM: {len(self.ntlm_entries)} 个用户")
            if self.sha512_groups:
                total = sum(len(v) for v in self.sha512_groups.values())
                print(f"    - SHA-512 Crypt: {total} 个用户 ({len(self.sha512_groups)} 个盐值组)")
            if self.sha256_groups:
                total = sum(len(v) for v in self.sha256_groups.values())
                print(f"    - SHA-256 Crypt: {total} 个用户 ({len(self.sha256_groups)} 个盐值组)")
            if self.md5_groups:
                total = sum(len(v) for v in self.md5_groups.values())
                print(f"    - MD5 Crypt: {total} 个用户 ({len(self.md5_groups)} 个盐值组)")
            print()
    
    def crack_password(self, password: str) -> List[Tuple[str, str]]:
        results = []
        
        if self.ntlm_entries:
            ntlm_results = self.cracker.verify_ntlm_batch(password, self.ntlm_entries)
            results.extend(ntlm_results)
        
        for salt, users in self.sha512_groups.items():
            first_hash = users[0][1]
            if self.cracker.verify_sha512_crypt(password, first_hash):
                computed_hash = None
                for username, target_hash in users:
                    if computed_hash is None:
                        if self.cracker.verify_sha512_crypt(password, target_hash):
                            results.append((username, password))
                            computed_hash = target_hash
                    elif computed_hash == target_hash:
                        results.append((username, password))
        
        for salt, users in self.sha256_groups.items():
            first_hash = users[0][1]
            if self.cracker.verify_sha256_crypt(password, first_hash):
                computed_hash = None
                for username, target_hash in users:
                    if computed_hash is None:
                        if self.cracker.verify_sha256_crypt(password, target_hash):
                            results.append((username, password))
                            computed_hash = target_hash
                    elif computed_hash == target_hash:
                        results.append((username, password))
        
        for salt, users in self.md5_groups.items():
            first_hash = users[0][1]
            if self.cracker.verify_md5_crypt(password, first_hash):
                computed_hash = None
                for username, target_hash in users:
                    if computed_hash is None:
                        if self.cracker.verify_md5_crypt(password, target_hash):
                            results.append((username, password))
                            computed_hash = target_hash
                    elif computed_hash == target_hash:
                        results.append((username, password))
        
        return results


class AtomicCounter:
    def __init__(self):
        self._value = 0
        self._lock = threading.Lock()
    
    def increment(self, n: int = 1) -> int:
        with self._lock:
            self._value += n
            return self._value
    
    def value(self) -> int:
        with self._lock:
            return self._value
    
    def reset(self):
        with self._lock:
            self._value = 0


class OptimizedWorker(threading.Thread):
    def __init__(
        self,
        grouped_cracker: SaltGroupedCracker,
        password_queue: queue.Queue,
        result_queue: queue.Queue,
        stop_event: threading.Event,
        progress_counter: AtomicCounter,
        cracked_users: Set[str],
        cracked_lock: threading.Lock,
        verbose: bool = False
    ):
        super().__init__()
        self.grouped_cracker = grouped_cracker
        self.password_queue = password_queue
        self.result_queue = result_queue
        self.stop_event = stop_event
        self.progress_counter = progress_counter
        self.cracked_users = cracked_users
        self.cracked_lock = cracked_lock
        self.verbose = verbose
    
    def run(self):
        while not self.stop_event.is_set():
            try:
                password = self.password_queue.get(timeout=0.1)
            except queue.Empty:
                continue
            
            if password is None:
                self.password_queue.task_done()
                break
            
            results = self.grouped_cracker.crack_password(password)
            
            for username, found_password in results:
                with self.cracked_lock:
                    if username not in self.cracked_users:
                        self.cracked_users.add(username)
                        self.result_queue.put((username, found_password))
            
            self.progress_counter.increment(1)
            self.password_queue.task_done()


def load_dictionary(file_path: str) -> List[str]:
    passwords = []
    with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
        for line in f:
            password = line.rstrip('\n\r')
            if password:
                passwords.append(password)
    return passwords


def check_algorithm_availability(entries: List[HashEntry]) -> Tuple[bool, str]:
    algorithms_needed = set()
    for entry in entries:
        if entry.algorithm != 'unknown':
            algorithms_needed.add(entry.algorithm)
    
    cracker = OptimizedHashCracker(verbose=False)
    missing = []
    for algo in algorithms_needed:
        if not cracker.availability.get(algo, False):
            missing.append(algo)
    
    if missing:
        return False, ", ".join(missing)
    return True, ""


def main():
    parser = argparse.ArgumentParser(
        description='密码哈希离线碰撞工具 - 优化版',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
支持的哈希格式:
  - NTLM (Windows): 32位十六进制哈希 或 pwdump格式
  - SHA-512 Crypt (Linux): $6$...
  - SHA-256 Crypt (Linux): $5$...
  - MD5 Crypt (Linux): $1$...

优化特性:
  - 自动识别哈希算法
  - 单次哈希计算，匹配所有同盐值用户
  - 按盐值分组优化，减少重复计算
  - 精确的进度统计
        '''
    )
    
    parser.add_argument(
        '--hash-file', 
        help='哈希文件路径（支持多种格式: shadow, SAM pwdump, 用户名:哈希, 纯哈希)'
    )
    parser.add_argument(
        '--dictionary', 
        help='字典文件路径'
    )
    parser.add_argument(
        '--algorithm', 
        choices=['ntlm', 'sha512crypt', 'sha256crypt', 'md5crypt', 'auto'],
        default='auto',
        help='哈希算法（默认auto自动识别)'
    )
    parser.add_argument(
        '--threads', 
        type=int, 
        default=4, 
        help='并行线程数（默认4）'
    )
    parser.add_argument(
        '--verbose', 
        action='store_true', 
        help='显示详细进度信息'
    )
    parser.add_argument(
        '--show-avail',
        action='store_true',
        help='显示可用的哈希算法和依赖项'
    )
    
    args = parser.parse_args()
    
    if args.show_avail:
        print("=" * 60)
        print("哈希算法支持状态")
        print("=" * 60)
        cracker = OptimizedHashCracker(verbose=True)
        print()
        print("安装依赖:")
        print("  - NTLM支持: pip install pycryptodome")
        print("  - Crypt支持: pip install passlib")
        sys.exit(0)
    
    if not args.hash_file or not args.dictionary:
        parser.print_help()
        print()
        print("提示: 使用 --show-avail 查看算法支持状态")
        sys.exit(1)
    
    if args.verbose:
        print("=" * 60)
        print("密码哈希离线碰撞工具 - 优化版")
        print("=" * 60)
        print()
        print(f"[*] 哈希文件: {args.hash_file}")
        print(f"[*] 字典文件: {args.dictionary}")
        print(f"[*] 算法模式: {args.algorithm}")
        print(f"[*] 线程数: {args.threads}")
        print()
    
    if not os.path.exists(args.hash_file):
        print(f"[!] 错误: 哈希文件不存在: {args.hash_file}")
        sys.exit(1)
    
    if not os.path.exists(args.dictionary):
        print(f"[!] 错误: 字典文件不存在: {args.dictionary}")
        sys.exit(1)
    
    if args.verbose:
        print("[*] 解析哈希文件...")
    
    entries = UniversalHashParser.parse_file(args.hash_file)
    
    if not entries:
        print("[!] 未找到有效的哈希条目")
        sys.exit(0)
    
    unknown_entries = [e for e in entries if e.algorithm == 'unknown']
    if unknown_entries:
        print(f"[!] 警告: {len(unknown_entries)} 个条目无法识别算法，将跳过")
        entries = [e for e in entries if e.algorithm != 'unknown']
        if not entries:
            print("[!] 没有可识别的哈希条目")
            sys.exit(0)
    
    available, missing = check_algorithm_availability(entries)
    if not available:
        print(f"[!] 错误: 以下算法缺少依赖未安装: {missing}")
        print(f"[!] 提示: 运行 --show-avail 查看依赖安装方法")
        cracker = OptimizedHashCracker(verbose=False)
        for algo in missing.split(', '):
            print(f"    - {algo}: {cracker.get_missing_deps_message(algo)}")
        sys.exit(1)
    
    if args.verbose:
        print(f"[*] 加载了 {len(entries)} 个有效哈希条目")
        for entry in entries[:5]:
            display_hash = entry.hash_value[:40] + "..." if len(entry.hash_value) > 40 else entry.hash_value
            print(f"    - {entry.username} ({entry.algorithm}): {display_hash}")
        if len(entries) > 5:
            print(f"    ... 还有 {len(entries) - 5} 个")
        print()
    
    if args.verbose:
        print("[*] 加载字典...")
    
    passwords = load_dictionary(args.dictionary)
    
    if not passwords:
        print("[!] 字典文件为空")
        sys.exit(0)
    
    if args.verbose:
        print(f"[*] 加载了 {len(passwords)} 个密码候选")
        print("[*] 按盐值分组优化...")
        print()
    
    grouped_cracker = SaltGroupedCracker(entries, verbose=args.verbose)
    
    found_credentials: Dict[str, str] = {}
    cracked_users: Set[str] = set()
    cracked_lock = threading.Lock()
    
    password_queue: queue.Queue = queue.Queue(maxsize=args.threads * 10)
    result_queue: queue.Queue = queue.Queue()
    stop_event = threading.Event()
    progress_counter = AtomicCounter()
    
    total_passwords = len(passwords)
    
    workers = []
    for _ in range(args.threads):
        worker = OptimizedWorker(
            grouped_cracker=grouped_cracker,
            password_queue=password_queue,
            result_queue=result_queue,
            stop_event=stop_event,
            progress_counter=progress_counter,
            cracked_users=cracked_users,
            cracked_lock=cracked_lock,
            verbose=args.verbose
        )
        worker.start()
        workers.append(worker)
    
    if args.verbose:
        print("[*] 开始碰撞...")
        print()
    
    last_progress = 0
    report_interval = max(1, total_passwords // 100)
    
    for i, password in enumerate(passwords):
        if stop_event.is_set():
            break
        
        while True:
            try:
                password_queue.put(password, timeout=0.1)
                break
            except queue.Full:
                while not result_queue.empty():
                    try:
                        username, found_password = result_queue.get_nowait()
                        if username not in found_credentials:
                            found_credentials[username] = found_password
                            print(f"[+] 找到密码: {username}:{found_password}")
                    except queue.Empty:
                        break
                
                current = progress_counter.value()
                if args.verbose and current >= last_progress + report_interval:
                    progress = (current / total_passwords) * 100
                    with cracked_lock:
                        cracked_count = len(cracked_users)
                    print(f"[*] 进度: {current}/{total_passwords} ({progress:.1f}%) - 已破解: {cracked_count}/{len(entries)}")
                    last_progress = current
    
    for _ in range(args.threads):
        password_queue.put(None)
    
    while any(w.is_alive() for w in workers):
        while not result_queue.empty():
            try:
                username, found_password = result_queue.get_nowait()
                if username not in found_credentials:
                    found_credentials[username] = found_password
                    print(f"[+] 找到密码: {username}:{found_password}")
            except queue.Empty:
                break
        
        current = progress_counter.value()
        if args.verbose and current >= last_progress + report_interval:
            progress = (current / total_passwords) * 100
            with cracked_lock:
                cracked_count = len(cracked_users)
            print(f"[*] 进度: {current}/{total_passwords} ({progress:.1f}%) - 已破解: {cracked_count}/{len(entries)}")
            last_progress = current
        
        for worker in workers:
            worker.join(timeout=0.1)
    
    while not result_queue.empty():
        try:
            username, found_password = result_queue.get_nowait()
            if username not in found_credentials:
                found_credentials[username] = found_password
                print(f"[+] 找到密码: {username}:{found_password}")
        except queue.Empty:
            break
    
    final_progress = progress_counter.value()
    print()
    print("=" * 50)
    print("碰撞完成")
    print("=" * 50)
    print(f"总用户数: {len(entries)}")
    print(f"已破解: {len(found_credentials)}")
    print(f"弱密码比例: {(len(found_credentials) / len(entries) * 100) if entries else 0:.2f}%")
    print(f"已尝试密码数: {final_progress}")
    print()
    
    if found_credentials:
        print("已破解的凭据:")
        for username, password in found_credentials.items():
            print(f"  {username}:{password}")
    else:
        print("未找到任何匹配的密码")


if __name__ == '__main__':
    main()
