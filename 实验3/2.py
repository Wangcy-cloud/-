import random
from math import gcd
from sympy import mod_inverse
import secrets


def is_prime(n: int, k: int = 5) -> bool:
    """
    使用Miller-Rabin素性测试判断一个整数是否为素数
    """
    if n <= 1:
        return False
    if n <= 3:
        return True
    if n % 2 == 0:
        return False
    
    # 将n-1写成2^r * d的形式
    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2
    
    def check_composite(a):
        """检查a是否为n是合数的证据"""
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            return False
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                return False
        return True
    
    # 进行k次测试
    for _ in range(k):
        a = random.randrange(2, n - 1)
        if check_composite(a):
            return False
    return True


def generate_large_prime(bits: int = 16) -> int:
    """
    生成指定比特长度的大素数
    """
    while True:
        # 使用secrets模块生成密码学安全的随机数
        num = secrets.randbits(bits)
        # 确保是奇数且达到指定位数
        num |= (1 << (bits - 1)) | 1
        if is_prime(num):
            return num


def generate_rsa_keys(bits: int = 16) -> tuple[tuple[int, int], tuple[int, int, int, int]]:
    """
    生成RSA密钥对（公钥和私钥）
    """
    while True:
        # 生成两个不同的大素数
        p = generate_large_prime(bits)
        q = generate_large_prime(bits)
        while p == q:
            q = generate_large_prime(bits)
        
        n = p * q
        phi_n = (p - 1) * (q - 1)
        
        # 选择更安全的公钥指数
        e = 65537  # 常用的公钥指数，比3更安全
        if gcd(e, phi_n) == 1:
            break
    
    # 计算私钥指数
    d = mod_inverse(e, phi_n)
    
    # 返回包含p, q的私钥，用于中国剩余定理加速解密
    return (e, n), (d, p, q, n)


def encrypt(plaintext: str, pub_key: tuple[int, int]) -> list[int]:
    """
    使用RSA公钥加密明文
    """
    e, n = pub_key
    ciphertext = []
    
    for char in plaintext:
        # 添加简单的填充以防止低指数攻击
        m = ord(char)
        # 简单的随机填充
        padded_m = (m << 8) | random.randint(1, 255)
        # 确保填充后的消息小于n
        if padded_m >= n:
            padded_m = m  # 如果填充后太大，回退到无填充
        
        c = pow(padded_m, e, n)
        ciphertext.append(c)
    
    return ciphertext


def decrypt(ciphertext: list[int], priv_key: tuple[int, int, int, int]) -> str:
    """
    使用RSA私钥解密密文（使用中国剩余定理加速）

    """
    d, p, q, n = priv_key
    plaintext_chars = []
    
    # 预计算中国剩余定理参数
    dp = d % (p - 1)
    dq = d % (q - 1)
    qinv = mod_inverse(q, p)
    
    for c in ciphertext:
        # 使用中国剩余定理加速解密
        m1 = pow(c, dp, p)
        m2 = pow(c, dq, q)
        h = (qinv * (m1 - m2)) % p
        m = (m2 + h * q) % n
        
        # 处理填充
        if m > 0xFFFF:  # 如果使用了填充
            char_code = m >> 8
        else:
            char_code = m
        
        plaintext_chars.append(chr(char_code))
    
    return ''.join(plaintext_chars)


def rsa_test() -> None:
    """测试RSA加密解密流程"""
    print("=== RSA加密解密测试 ===")
    
    # 生成密钥对
    pub_key, priv_key = generate_rsa_keys(bits=16)
    print(f"公钥 (e, n): {pub_key}")
    print(f"私钥 (d, p, q, n): ({priv_key[0]}, ..., {priv_key[3]})")
    print(f"模数 n 的比特长度: {priv_key[3].bit_length()}")
    
    # 测试消息
    test_messages = [
        "Hello RSA!",
        "测试中文",
        "1234567890",
        "!@#$%^&*()"
    ]
    
    for message in test_messages:
        print(f"\n测试消息: '{message}'")
        
        # 加密
        encrypted = encrypt(message, pub_key)
        print(f"密文 (前5个): {encrypted[:5]}...")
        
        # 解密
        decrypted = decrypt(encrypted, priv_key)
        print(f"解密结果: '{decrypted}'")
        
        # 验证
        if message == decrypted:
            print("✓ 加解密成功")
        else:
            print("✗ 加解密失败")


def benchmark_performance():
    """性能基准测试"""
    import time
    
    print("\n=== 性能测试 ===")
    start_time = time.time()
    
    # 生成密钥对
    pub_key, priv_key = generate_rsa_keys(bits=16)
    keygen_time = time.time() - start_time
    print(f"密钥生成时间: {keygen_time:.4f}秒")
    
    # 加密性能
    message = "A" * 100  # 100个字符
    start_time = time.time()
    encrypted = encrypt(message, pub_key)
    encrypt_time = time.time() - start_time
    print(f"加密100字符时间: {encrypt_time:.4f}秒")
    
    # 解密性能
    start_time = time.time()
    decrypted = decrypt(encrypted, priv_key)
    decrypt_time = time.time() - start_time
    print(f"解密100字符时间: {decrypt_time:.4f}秒")
    
    # 验证
    assert decrypted == message, "加解密验证失败"
    print("✓ 所有测试通过")


if __name__ == "__main__":
    rsa_test()
    benchmark_performance()
