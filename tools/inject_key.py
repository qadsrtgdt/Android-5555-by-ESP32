#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
把电脑上的 ADB 密钥注入成 main/adbkey.h。

为什么要用电脑那把钥匙：
    手机里 /data/misc/adb/adb_keys 已经记住了你电脑的 RSA 公钥，
    固件只要递上同一把公钥（A_AUTH arg0=3），adbd 直接认，屏幕上根本不弹授权框。

生成符号：
    ADB_PUBKEY    —— adb 自己的 RSAPublicKey 格式的 base64（524 字节结构），
                     注意：不是 OpenSSH 的 "ssh-rsa AAAA..." 那种，A_AUTH(3) 只认这个
    ADB_KEY_PEM   —— PKCS#8 私钥，**默认不生成**，只有加 --with-pem 才内嵌
                     （手搓 ADB 的认证只需要公钥；私钥进镜像等于板子在手就是钥匙在手）

用法：
    py tools\\inject_key.py                  # 自动找 %USERPROFILE%\\.android\\adbkey，只出公钥
    py tools\\inject_key.py D:\\path\\adbkey   # 指定私钥
    py tools\\inject_key.py --with-pem        # 连私钥一起内嵌（仅签名调试分支需要）
"""
import base64
import os
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "main" / "adbkey.h"


def find_key():
    for env in ("USERPROFILE", "HOME"):
        base = os.environ.get(env)
        if base:
            p = pathlib.Path(base) / ".android" / "adbkey"
            if p.is_file():
                return p
    if os.name == "nt":
        p = pathlib.Path(r"C:\Windows\System32\config\systemprofile\.android\adbkey")
        if p.is_file():
            return p
    return None


def der_items(buf):
    """极简 DER 迭代器，返回 [(tag, value), ...]"""
    i, out = 0, []
    while i + 2 <= len(buf):
        tag = buf[i]
        i += 1
        ln = buf[i]
        i += 1
        if ln & 0x80:
            k = ln & 0x7F
            ln = int.from_bytes(buf[i:i + k], "big")
            i += k
        out.append((tag, buf[i:i + ln]))
        i += ln
    return out


def pem_to_rsa(pem):
    """PKCS#8 / PKCS#1 PEM -> (n, e, d)"""
    if "BEGIN RSA PRIVATE KEY" in pem:
        body = pem.split("-----BEGIN RSA PRIVATE KEY-----")[1].split("-----")[0]
        der = base64.b64decode("".join(body.split()))
        seq = [v for t, v in der_items(der) if t == 0x30][0]
    else:
        body = pem.split("-----BEGIN PRIVATE KEY-----")[1].split("-----")[0]
        der = base64.b64decode("".join(body.split()))
        outer = [v for t, v in der_items(der) if t == 0x30][0]
        pkcs1 = [v for t, v in der_items(outer) if t == 0x04][0]
        seq = [v for t, v in der_items(pkcs1) if t == 0x30][0]
    ints = [int.from_bytes(v, "big") for t, v in der_items(seq) if t == 0x02]
    return ints[1], ints[2], ints[3]      # n, e, d


def adb_pubkey_b64(n, e):
    """拼出 adb 的 RSAPublicKey 结构再 base64：words|n0inv|n[256]|rr[256]|e"""
    size = (n.bit_length() + 7) // 8
    if size != 256:
        raise SystemExit("[!] 只支持 2048 位 RSA，当前 %d 位" % (size * 8))
    n0inv = (-pow(n, -1, 1 << 32)) & 0xFFFFFFFF
    rr = pow(2, 512, n)
    blob = (b"\x40\x00\x00\x00"                      # words = 64 (小端)
            + n0inv.to_bytes(4, "little")
            + n.to_bytes(256, "big")[::-1]           # n 小端
            + rr.to_bytes(256, "big")[::-1]          # rr = R^2 mod n，小端
            + e.to_bytes(4, "little"))
    return base64.b64encode(blob).decode("ascii")


def read_pub_file(pem_path):
    """优先读同目录 adbkey.pub（adb 已经帮我们算好结构），尾部主机名要去掉"""
    pub = pem_path.with_name(pem_path.name + ".pub")
    if pub.is_file():
        raw = pub.read_text(encoding="ascii", errors="ignore").split()
        if raw:
            return raw[0]
    return None


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    src = pathlib.Path(args[0]) if args else find_key()
    if src is None or not src.is_file():
        print("[!] 找不到 adbkey。先跑一次 adb devices 生成，或：adb keygen %s"
              % (pathlib.Path.home() / ".android" / "adbkey"))
        return 1

    pem = src.read_text(encoding="ascii", errors="ignore").strip()
    if "PRIVATE KEY-----" not in pem:
        print("[!] %s 不是 PEM 私钥" % src)
        return 1

    n, e, _d = pem_to_rsa(pem)
    pub_b64 = read_pub_file(src) or adb_pubkey_b64(n, e)

    # R6：默认只把公钥塞进固件。手搓 ADB 的认证路径只需要递公钥（A_AUTH arg0=3），
    # 私钥只在诊断分支做 RSA 签名时才用得到；把私钥编进镜像等于"板子在手 = 钥匙在手"，
    # 所以默认不内嵌，需要签名调试时显式加 --with-pem。
    want_pem = "--with-pem" in sys.argv

    parts = [
        "/* 由 tools/inject_key.py 自动生成，请勿提交（.gitignore 已忽略本文件）。\n"
        "   公钥来自本机 ~/.android/adbkey.pub，手机已信任这把钥匙。 */\n",
        "#pragma once\n\n",
    ]
    if want_pem:
        body = pem.replace("\r\n", "\n").replace("\n", "\\n")
        parts.append('static const char ADB_KEY_PEM[] =\n    "%s";\n\n' % body)
    parts.append("/* adb RSAPublicKey 结构（524B）的 base64，供 A_AUTH arg0=3 递公钥 */\n")
    parts.append('static const char ADB_PUBKEY[] =\n    "%s";\n' % pub_b64)

    OUT.write_text("".join(parts), encoding="utf-8")
    print("[+] 已写入 %s" % OUT)
    print("    私钥: %s" % ("已内嵌 %d 字节（--with-pem，仅调试用）" % len(pem) if want_pem
                        else "未内嵌（默认：镜像里只有公钥）"))
    print("    公钥: %d 字符 base64（%s）" % (len(pub_b64), "取自 adbkey.pub" if read_pub_file(src) else "由 PEM 推导"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
