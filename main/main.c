/*
 * ESP32-S3 手搓 ADB Host —— 手机插上后自动执行 adb tcpip 5555
 *
 * 板子: ESP32-S3-N16R8 (ESP-IDF v5.x)
 * 角色: USB Host（不经过电脑），自己实现 ADB 消息层
 * 流程: 枚举 -> 认领 ADB 接口(FF/42/01) -> CNXN 握手 -> AUTH 签名 -> OPEN("tcpip:5555")
 *
 * 端口配置 (ESP32-S3 内部 USB PHY, 固定):
 *   GPIO19 = USB D-   GPIO20 = USB D+
 *   注意: 这两个脚同时是 USB-Serial-JTAG，所以控制台必须走 UART0（见 sdkconfig.defaults）
 */

#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/semphr.h"

#include "esp_err.h"
#include "esp_log.h"
#include "esp_intr_alloc.h"
#include "driver/gpio.h"

#include "usb/usb_host.h"
#include "mbedtls/bignum.h"

#include "adbkey.h"

/* R6：默认真实镜像里只有公钥，私钥不内嵌（板子在手 ≠ 钥匙在手）。
   诊断分支要用 RSA 签名时，先 py tools/inject_key.py --with-pem 再编。 */
#ifndef ADB_KEY_PEM
#define ADB_KEY_PEM ""
#endif

static const char *TAG = "adbhost";

#define ADB_TCP_PORT        5555
#define ADB_MAXDATA         4096
#define ADB_VERSION         0x01000001u
#define USB_IO_TIMEOUT_MS   3000
#define ADB_MSG_TIMEOUT_MS  6000

/*
 * GOOUUU 这类板子的 OTG 母座 VBUS 是 GPIO 经 MOS 管开关的，必须显式拉高才有 5V 输出。
 * 不驱动这个脚的话，栅极悬空，手机能勉强枚举但一吸电流就掉线（表现就是 Device gone 死循环）。
 * 板子不需要这个脚的，把 VBUS_EN_GPIO 设成 -1 即可。
 */
#define VBUS_EN_GPIO       4
#define VBUS_EN_LEVEL      1

/* 诊断开关：1 = 只枚举不 claim 不发包，静置 8s，用来区分「设备自己掉」还是「我们操作弄掉」 */
#define DIAG_IDLE_ONLY     0

/* ===================================================================== */
/*@@PORTABLE_BEGIN@@*/
/* 便携代码段：只用 libc + mbedtls_mpi，可用主机编译器单独验证          */
/* ===================================================================== */

#define RSA_DER_MAX 1280

/* DigestInfo 前缀 (SHA-1, RFC 8017 9.2 Note 1) */
static const uint8_t DIGESTINFO_SHA1[15] = {
    0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14
};

static int b64_val(char c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static int b64_decode(const char *s, size_t slen, uint8_t *out, size_t cap, size_t *olen)
{
    uint32_t acc = 0;
    int bits = 0;
    size_t o = 0;

    for (size_t i = 0; i < slen; i++) {
        if (s[i] == '=') break;
        int v = b64_val(s[i]);
        if (v < 0) continue;
        acc = (acc << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (o >= cap) return -1;
            out[o++] = (uint8_t)((acc >> bits) & 0xFFu);
        }
    }
    *olen = o;
    return 0;
}

/* PEM(单段) -> DER */
static int pem_to_der(const char *pem, uint8_t *der, size_t cap, size_t *dlen)
{
    const char *body = strstr(pem, "-----BEGIN");
    if (!body) return -1;
    body = strchr(body, '\n');
    if (!body) return -1;
    body++;

    const char *ends = strstr(body, "-----END");
    if (!ends) return -1;

    char b64[RSA_DER_MAX * 2];
    size_t n = 0;
    for (const char *p = body; p < ends; p++) {
        char c = *p;
        if (c == '\r' || c == '\n' || c == ' ' || c == '\t') continue;
        if (n + 1 >= sizeof(b64)) return -1;
        b64[n++] = c;
    }
    return b64_decode(b64, n, der, cap, dlen);
}

/* 读一个 TLV，返回 value 起点，*tag / *len 输出 */
static const uint8_t *der_tlv(const uint8_t *p, const uint8_t *end, uint8_t *tag, size_t *len)
{
    if (p + 2 > end) return NULL;
    uint8_t t = *p++;
    size_t l = *p++;
    if (l & 0x80) {
        size_t nb = l & 0x7F;
        if (nb == 0 || nb > 3 || p + nb > end) return NULL;
        l = 0;
        for (size_t i = 0; i < nb; i++) l = (l << 8) | *p++;
    }
    if (p + l > end) return NULL;
    *tag = t;
    *len = l;
    return p;
}

/*
 * 从 PEM 私钥中取出 RSA 的 n 和 d（大端字节，可能带前导 0x00）
 * 支持 PKCS#8 "PRIVATE KEY" 与 PKCS#1 "RSA PRIVATE KEY" 两种封装
 */
static int rsa_key_from_pem(const char *pem, uint8_t *der, size_t cap, size_t *derlen,
                            const uint8_t **n, size_t *nlen,
                            const uint8_t **d, size_t *dlen)
{
    if (pem_to_der(pem, der, cap, derlen) != 0) return -1;

    const uint8_t *p = der;
    const uint8_t *end = der + *derlen;
    const uint8_t *v;
    uint8_t tag;
    size_t len;

    v = der_tlv(p, end, &tag, &len);
    if (!v || tag != 0x30) return -2;
    p = v;
    end = v + len;

    v = der_tlv(p, end, &tag, &len);            /* version INTEGER */
    if (!v || tag != 0x02) return -3;
    p = v + len;

    v = der_tlv(p, end, &tag, &len);            /* 探测下一个元素 */
    if (!v) return -4;

    if (tag == 0x30) {                          /* PKCS#8: AlgorithmIdentifier + OCTET STRING */
        p = v + len;
        v = der_tlv(p, end, &tag, &len);
        if (!v || tag != 0x04) return -5;       /* privateKey OCTET STRING */
        p = v;
        end = v + len;
        v = der_tlv(p, end, &tag, &len);
        if (!v || tag != 0x30) return -6;       /* RSAPrivateKey SEQUENCE */
        p = v;
        end = v + len;
        v = der_tlv(p, end, &tag, &len);
        if (!v || tag != 0x02) return -7;       /* version INTEGER */
        p = v + len;
    } else if (tag != 0x02) {
        return -8;                              /* PKCS#1 下这里应该是 n */
    }

    v = der_tlv(p, end, &tag, &len);            /* n */
    if (!v || tag != 0x02) return -9;
    *n = v;
    *nlen = len;
    p = v + len;

    v = der_tlv(p, end, &tag, &len);            /* e */
    if (!v || tag != 0x02) return -10;
    p = v + len;

    v = der_tlv(p, end, &tag, &len);            /* d */
    if (!v || tag != 0x02) return -11;
    *d = v;
    *dlen = len;
    return 0;
}

/* ---------------- SHA-1 ---------------- */

typedef struct {
    uint32_t h[5];
    uint64_t total;
    uint8_t buf[64];
    size_t buflen;
} sha1_ctx;

static uint32_t sha1_rol(uint32_t x, int n)
{
    return (x << n) | (x >> (32 - n));
}

static void sha1_block(sha1_ctx *c, const uint8_t *p)
{
    uint32_t w[80];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)p[i * 4] << 24) | ((uint32_t)p[i * 4 + 1] << 16) |
               ((uint32_t)p[i * 4 + 2] << 8) | (uint32_t)p[i * 4 + 3];
    }
    for (int i = 16; i < 80; i++) {
        w[i] = sha1_rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    }

    uint32_t a = c->h[0], b = c->h[1], cc = c->h[2], d = c->h[3], e = c->h[4];
    for (int i = 0; i < 80; i++) {
        uint32_t f, k;
        if (i < 20)      { f = (b & cc) | ((~b) & d);            k = 0x5A827999u; }
        else if (i < 40) { f = b ^ cc ^ d;                        k = 0x6ED9EBA1u; }
        else if (i < 60) { f = (b & cc) | (b & d) | (cc & d);      k = 0x8F1BBCDCu; }
        else             { f = b ^ cc ^ d;                        k = 0xCA62C1D6u; }
        uint32_t t = sha1_rol(a, 5) + f + e + k + w[i];
        e = d;
        d = cc;
        cc = sha1_rol(b, 30);
        b = a;
        a = t;
    }
    c->h[0] += a;
    c->h[1] += b;
    c->h[2] += cc;
    c->h[3] += d;
    c->h[4] += e;
}

static void sha1_init(sha1_ctx *c)
{
    c->h[0] = 0x67452301u;
    c->h[1] = 0xEFCDAB89u;
    c->h[2] = 0x98BADCFEu;
    c->h[3] = 0x10325476u;
    c->h[4] = 0xC3D2E1F0u;
    c->total = 0;
    c->buflen = 0;
}

static void sha1_update(sha1_ctx *c, const uint8_t *p, size_t n)
{
    c->total += n;
    while (n) {
        size_t take = 64 - c->buflen;
        if (take > n) take = n;
        memcpy(c->buf + c->buflen, p, take);
        c->buflen += take;
        p += take;
        n -= take;
        if (c->buflen == 64) {
            sha1_block(c, c->buf);
            c->buflen = 0;
        }
    }
}

static void sha1_final(sha1_ctx *c, uint8_t out[20])
{
    uint64_t bits = c->total * 8;
    const uint8_t pad80 = 0x80;
    const uint8_t pad00 = 0x00;
    uint8_t lb[8];

    sha1_update(c, &pad80, 1);
    while (c->buflen != 56) sha1_update(c, &pad00, 1);
    for (int i = 0; i < 8; i++) lb[i] = (uint8_t)(bits >> (56 - 8 * i));
    sha1_update(c, lb, 8);

    for (int i = 0; i < 5; i++) {
        out[i * 4 + 0] = (uint8_t)(c->h[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(c->h[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(c->h[i] >> 8);
        out[i * 4 + 3] = (uint8_t)(c->h[i]);
    }
}

static void __attribute__((unused)) sha1_calc(const uint8_t *p, size_t n, uint8_t out[20])
{
    sha1_ctx c;
    sha1_init(&c);
    sha1_update(&c, p, n);
    sha1_final(&c, out);
}

/* ---------------- RSA PKCS#1 v1.5 签名 ---------------- */

/* EM = 0x00 0x01 FF...FF 0x00 || DigestInfo(SHA1) */
static int rsa_build_em(const uint8_t hash[20], uint8_t *em, size_t k)
{
    size_t di = sizeof(DIGESTINFO_SHA1) + 20;   /* 35 */
    if (k < di + 11) return -1;

    size_t ps = k - di - 3;
    em[0] = 0x00;
    em[1] = 0x01;
    memset(em + 2, 0xFF, ps);
    em[2 + ps] = 0x00;
    memcpy(em + 3 + ps, DIGESTINFO_SHA1, sizeof(DIGESTINFO_SHA1));
    memcpy(em + 3 + ps + sizeof(DIGESTINFO_SHA1), hash, 20);
    return 0;
}

/*
 * 用内嵌私钥对 20 字节 SHA-1 摘要做 PKCS#1 v1.5 签名，k = 模长(256)
 * 返回 0 成功；<0 失败（-1 PEM 解析失败，-2 密钥长度不对，-3 大数运算失败）
 */
static int __attribute__((unused)) rsa_sign_sha1(const char *pem, const uint8_t hash[20], uint8_t *sig, size_t k)
{
    static uint8_t der[RSA_DER_MAX];
    size_t derlen = 0;
    const uint8_t *nb = NULL, *db = NULL;
    size_t nlen = 0, dlen = 0;
    int rc;

    rc = rsa_key_from_pem(pem, der, sizeof(der), &derlen, &nb, &nlen, &db, &dlen);
    if (rc != 0) return -1;

    size_t eff = nlen;
    while (eff > 1 && nb[0] == 0x00) { nb++; eff--; }
    if (eff != k) return -2;

    uint8_t em[512];
    if (k > sizeof(em)) return -2;
    if (rsa_build_em(hash, em, k) != 0) return -2;

    mbedtls_mpi N, D, M, R;
    mbedtls_mpi_init(&N);
    mbedtls_mpi_init(&D);
    mbedtls_mpi_init(&M);
    mbedtls_mpi_init(&R);

    rc = mbedtls_mpi_read_binary(&N, nb, eff);
    if (rc == 0) rc = mbedtls_mpi_read_binary(&D, db, dlen);
    if (rc == 0) rc = mbedtls_mpi_read_binary(&M, em, k);
    if (rc == 0) rc = mbedtls_mpi_exp_mod(&R, &M, &D, &N, NULL);
    if (rc == 0) rc = mbedtls_mpi_write_binary(&R, sig, k);

    mbedtls_mpi_free(&N);
    mbedtls_mpi_free(&D);
    mbedtls_mpi_free(&M);
    mbedtls_mpi_free(&R);
    return rc == 0 ? 0 : -3;
}

/*@@PORTABLE_END@@*/
/* ===================================================================== */
/* 便携代码段结束                                                        */
/* ===================================================================== */

/* ---------------- USB 主机层 ---------------- */

#define EP_DIR_IN 0x80

static usb_host_client_handle_t s_client = NULL;
static SemaphoreHandle_t s_io_sem = NULL;       /* 传输完成信号 */
static SemaphoreHandle_t s_new_dev_sem = NULL;  /* 新设备枚举 */
static volatile int s_io_status = 0;
static volatile int s_io_actual = 0;
static volatile uint8_t s_new_dev_addr = 0;

/* 跨核共享标志：客户端回调（写）与任务（读）之间没有锁，统一走原子访问（R3） */
static volatile unsigned char s_dev_gone_f = 0;
#define DEV_GONE()          __atomic_load_n(&s_dev_gone_f, __ATOMIC_ACQUIRE)
#define SET_DEV_GONE(v)     __atomic_store_n(&s_dev_gone_f, (unsigned char)(v), __ATOMIC_RELEASE)

static usb_transfer_t *s_xfer_in = NULL;
static usb_transfer_t *s_xfer_out = NULL;
static uint8_t s_ep_in = 0;
static uint8_t s_ep_out = 0;

/* 接收环形/线性缓冲 */
static uint8_t s_rx[8192];
static size_t s_rx_len = 0;

/* 发送缓冲：24 字节头 + 最大负载 */
static uint8_t s_tx[24 + ADB_MAXDATA];
static uint8_t s_payload[ADB_MAXDATA];

/* 超时被顶下来的传输对象：回调回来之前不能 free，但也不能每次都新分配（R2）。
   只保留一个待回收槽，等它的回调到齐后再释放，把泄漏从"每次超时 4KB"压成常数 1 个。 */
static usb_transfer_t *s_xfer_stale = NULL;
static volatile unsigned char s_stale_done_f = 0;
#define STALE_DONE()        __atomic_load_n(&s_stale_done_f, __ATOMIC_ACQUIRE)
#define SET_STALE_DONE(v)   __atomic_store_n(&s_stale_done_f, (unsigned char)(v), __ATOMIC_RELEASE)

/* ADB 命令字 */
#define A_SYNC 0x434e5953u
#define A_CNXN 0x4e584e43u
#define A_OPEN 0x4e45504fu
#define A_OKAY 0x59414b4fu
#define A_CLSE 0x45534c43u
#define A_WRTE 0x45545257u
#define A_AUTH 0x48545541u
#define A_STLS 0x534c5453u

#define AUTH_TOKEN      1
#define AUTH_SIGNATURE  2

static void le32_put(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v);
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static uint32_t le32_get(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint32_t adb_crc32(const uint8_t *p, size_t n)
{
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; i++) {
        c ^= p[i];
        for (int k = 0; k < 8; k++) {
            c = (c & 1u) ? ((c >> 1) ^ 0xEDB88320u) : (c >> 1);
        }
    }
    return c ^ 0xFFFFFFFFu;
}

static void usb_io_cb(usb_transfer_t *t)
{
    if (t == s_xfer_stale) {
        SET_STALE_DONE(1);            /* 迟到的旧传输：标记可回收，由 xfer_reap_stale 释放 */
        return;
    }
    if (t != s_xfer_in && t != s_xfer_out) return;   /* 已作废的传输，忽略 */
    s_io_status = (int)t->status;
    s_io_actual = t->actual_num_bytes;
    xSemaphoreGive(s_io_sem);
}

static const char *xfer_status_str(int st)
{
    switch (st) {
    case USB_TRANSFER_STATUS_COMPLETED: return "COMPLETED";
    case USB_TRANSFER_STATUS_ERROR:     return "ERROR";
    case USB_TRANSFER_STATUS_TIMED_OUT: return "TIMED_OUT";
    case USB_TRANSFER_STATUS_CANCELED:  return "CANCELED";
    case USB_TRANSFER_STATUS_STALL:     return "STALL";
    case USB_TRANSFER_STATUS_NO_DEVICE: return "NO_DEVICE";
    default:                            return "UNKNOWN";
    }
}

static usb_device_handle_t s_dev_handle = NULL;
static int s_io_timeout_ms = USB_IO_TIMEOUT_MS;

/* tcpip 成功标志。R1：不再永久闩死——手机重启会让 tcpip 失效，
   所以记录成功时刻，超过 DONE_REARM_MS 后再见到设备就允许重跑一次。 */
static volatile unsigned char s_done_f = 0;
#define DONE()              __atomic_load_n(&s_done_f, __ATOMIC_ACQUIRE)
#define SET_DONE(v)         __atomic_store_n(&s_done_f, (unsigned char)(v), __ATOMIC_RELEASE)
#define DONE_REARM_MS       30000        /* 手机重启 >30s 才可能重新枚举，短于这个时间的重连属于 adbd 重启 */
static int64_t s_done_ms = 0;

static int64_t s_pubkey_sent_ms = 0;          /* 上一次递公钥的时刻，用于节流 */

static void xfer_reap_stale(void)
{
    if (s_xfer_stale && STALE_DONE()) {
        if (usb_host_transfer_free(s_xfer_stale) == ESP_OK) {
            s_xfer_stale = NULL;
        }
    }
}

static void xfer_recover(int in)
{
    usb_transfer_t *old = in ? s_xfer_in : s_xfer_out;
    usb_transfer_t *nt = NULL;

    xfer_reap_stale();                     /* 上一轮的旧对象先回收 */
    if (usb_host_transfer_alloc(ADB_MAXDATA + 64, 0, &nt) != ESP_OK) {
        ESP_LOGE(TAG, "重建传输对象失败");
        return;
    }
    nt->device_handle = s_dev_handle;

    if (s_xfer_stale == NULL) {
        SET_STALE_DONE(0);
        s_xfer_stale = old;                /* 旧对象挂进回收槽，回调到齐后释放 */
    } else {
        ESP_LOGW(TAG, "回收槽被占，本次超时仍会漏掉一个传输对象");
    }
    if (in) s_xfer_in = nt; else s_xfer_out = nt;
}

/* 一次 bulk 传输（同步等待） */
static esp_err_t usb_bulk(uint8_t ep, usb_transfer_t *xfer,
                          const uint8_t *tx, int len, int *actual)
{
    if (len < 0 || len > (int)xfer->data_buffer_size) return ESP_ERR_INVALID_SIZE;

    xSemaphoreTake(s_io_sem, 0);

    if (!(ep & EP_DIR_IN) && tx && len > 0) {
        memcpy(xfer->data_buffer, tx, len);
    }

    xfer->bEndpointAddress = ep;
    xfer->num_bytes = len;
    xfer->timeout_ms = (uint32_t)s_io_timeout_ms;
    xfer->context = NULL;
    xfer->callback = usb_io_cb;

    esp_err_t err = usb_host_transfer_submit(xfer);
    if (err != ESP_OK) return err;

    if (xSemaphoreTake(s_io_sem, pdMS_TO_TICKS(s_io_timeout_ms + 400)) != pdTRUE) {
        /* 传输还挂在总线上，必须重建这个传输对象，否则它会一直 ESP_ERR_NOT_FINISHED */
        ESP_LOGW(TAG, "ep 0x%02x 超时, 重建传输对象", ep);
        xfer_recover((ep & EP_DIR_IN) ? 1 : 0);
        return ESP_ERR_TIMEOUT;
    }
    if (s_io_status != (int)USB_TRANSFER_STATUS_COMPLETED) {
        ESP_LOGW(TAG, "EP 0x%02x 传输失败: status=%d (%s), actual=%d",
                 ep, s_io_status, xfer_status_str(s_io_status), s_io_actual);
        return ESP_FAIL;
    }
    if (actual) *actual = s_io_actual;
    return ESP_OK;
}

/* 保证 s_rx 里至少有 need 字节 */
static esp_err_t rx_fill(size_t need)
{
    while (s_rx_len < need) {
        int got = 0;
        int want = (int)(sizeof(s_rx) - s_rx_len);
        if (want > (int)s_xfer_in->data_buffer_size) want = (int)s_xfer_in->data_buffer_size;

        esp_err_t err = usb_bulk(s_ep_in, s_xfer_in, NULL, want, &got);
        if (err != ESP_OK) return err;
        if (got <= 0) return ESP_FAIL;
        memcpy(s_rx + s_rx_len, s_xfer_in->data_buffer, (size_t)got);
        s_rx_len += (size_t)got;
    }
    return ESP_OK;
}

static void rx_consume(size_t n)
{
    if (n >= s_rx_len) {
        s_rx_len = 0;
        return;
    }
    memmove(s_rx, s_rx + n, s_rx_len - n);
    s_rx_len -= n;
}

/* 读一条完整的 ADB 消息 */
static esp_err_t adb_read_msg(uint32_t *cmd, uint32_t *a0, uint32_t *a1,
                              uint8_t *pl, size_t cap, size_t *pllen)
{
    if (rx_fill(24) != ESP_OK) return ESP_FAIL;

    uint32_t command = le32_get(s_rx + 0);
    uint32_t arg0 = le32_get(s_rx + 4);
    uint32_t arg1 = le32_get(s_rx + 8);
    uint32_t len = le32_get(s_rx + 12);
    uint32_t magic = le32_get(s_rx + 20);

    if ((command ^ 0xFFFFFFFFu) != magic) {
        ESP_LOGE(TAG, "ADB 头校验失败 cmd=0x%08x magic=0x%08x", (unsigned)command, (unsigned)magic);
        rx_consume(s_rx_len);
        return ESP_ERR_INVALID_CRC;
    }
    rx_consume(24);                        /* 头先吃掉，负载再按 len 走 */

    if (len > cap) {
        /* 我们对外协商的是 maxdata=262144，但本地只有 ADB_MAXDATA（R4）。
           截断保留前 cap 字节，剩下的从 USB 上读掉丢弃，保证后续流不串位。 */
        ESP_LOGW(TAG, "负载 %u > 缓冲 %u：截断保留前 %u 字节，丢弃余下 %u 字节",
                 (unsigned)len, (unsigned)cap, (unsigned)cap, (unsigned)(len - cap));
        size_t keep = cap;
        if (keep) {
            if (rx_fill(keep) != ESP_OK) return ESP_FAIL;
            memcpy(pl, s_rx, keep);
            rx_consume(keep);
        }
        size_t drop = len - keep;
        while (drop) {
            size_t chunk = drop < sizeof(s_payload) ? drop : sizeof(s_payload);
            if (rx_fill(chunk) != ESP_OK) return ESP_FAIL;
            rx_consume(chunk);
            drop -= chunk;
        }
        *cmd = command;
        *a0 = arg0;
        *a1 = arg1;
        if (pllen) *pllen = keep;
        return ESP_OK;
    }

    if (len) {
        if (rx_fill(len) != ESP_OK) return ESP_FAIL;
        memcpy(pl, s_rx, len);
        rx_consume(len);
    }
    *cmd = command;
    *a0 = arg0;
    *a1 = arg1;
    if (pllen) *pllen = len;
    return ESP_OK;
}

static esp_err_t adb_send(uint32_t cmd, uint32_t a0, uint32_t a1,
                          const void *data, uint32_t len)
{
    if (len > ADB_MAXDATA) return ESP_ERR_INVALID_SIZE;

    le32_put(s_tx + 0, cmd);
    le32_put(s_tx + 4, a0);
    le32_put(s_tx + 8, a1);
    le32_put(s_tx + 12, len);
    le32_put(s_tx + 16, len ? adb_crc32((const uint8_t *)data, len) : 0);
    le32_put(s_tx + 20, cmd ^ 0xFFFFFFFFu);
    if (len && data) memcpy(s_tx + 24, data, len);

    int sent = 0;

    /* 关键：头 24 字节和负载必须分成两次 USB 传输。
       functionfs 一次 read 只取走一个 USB 请求，多余的字节会被丢掉，
       所以真机 adb 也是 send_packet 里分两次 write 的。 */
    esp_err_t err = usb_bulk(s_ep_out, s_xfer_out, s_tx, 24, &sent);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "USB 发送头失败: %s", esp_err_to_name(err));
        return err;
    }
    if (sent != 24) {
        ESP_LOGE(TAG, "USB 发送头不完整: %d/24", sent);
        return ESP_FAIL;
    }

    if (len) {
        /* 负载最后 40 字节单独一包，保证结尾是短包（等价于 libusb 的 ZERO_PACKET） */
        uint32_t first = (len > 40) ? (len - 40) : len;
        sent = 0;
        err = usb_bulk(s_ep_out, s_xfer_out, s_tx + 24, (int)first, &sent);
        if (err != ESP_OK) {
            ESP_LOGE(TAG, "USB 发送负载失败: %s", esp_err_to_name(err));
            return err;
        }
        if (sent != (int)first) {
            ESP_LOGE(TAG, "USB 发送负载不完整: %d/%u", sent, (unsigned)first);
            return ESP_FAIL;
        }
        if (len > first) {
            sent = 0;
            err = usb_bulk(s_ep_out, s_xfer_out, s_tx + 24 + first, (int)(len - first), &sent);
            if (err != ESP_OK) {
                ESP_LOGE(TAG, "USB 发送负载尾包失败: %s", esp_err_to_name(err));
                return err;
            }
            if (sent != (int)(len - first)) {
                ESP_LOGE(TAG, "USB 发送负载尾包不完整: %d/%u", sent, (unsigned)(len - first));
                return ESP_FAIL;
            }
        }
    }

    ESP_LOGW(TAG, "TX cmd=0x%08x 负载=%u (头/负载分两包)", (unsigned)cmd, (unsigned)len);
    return ESP_OK;
}

/* ---------------- ADB 协议流程 ---------------- */

static void __attribute__((unused)) hex_dump_log(const char *tag, const uint8_t *b, int n)
{
    char line[200];
    for (int off = 0; off < n; off += 32) {
        int m = (n - off) > 32 ? 32 : (n - off);
        line[0] = 0;
        for (int i = 0; i < m; i++) snprintf(line + i * 2, 3, "%02x", b[off + i]);
        line[m * 2] = 0;
        ESP_LOGW(TAG, "%s[%d]=%s", tag, off, line);
    }
}

static int adb_handshake(void)
{
    uint8_t hash[20];
    uint8_t sig[256];
    int auth_tries = 0;

    esp_err_t err = adb_send(A_CNXN, 0x01000001u, 262144u, NULL, 0);
    if (err != ESP_OK) return -1;

    for (int i = 0; i < 30; i++) {
        uint32_t cmd = 0, a0 = 0, a1 = 0;
        size_t len = 0;

        err = adb_read_msg(&cmd, &a0, &a1, s_payload, sizeof(s_payload), &len);
        if (err != ESP_OK) {
            if (auth_tries >= 2) {
                ESP_LOGW(TAG, "仍在等手机授权(还没点“允许”?), 继续等…");
                continue;
            }
            ESP_LOGE(TAG, "读消息失败: %s", esp_err_to_name(err));
            return -2;
        }

        if (cmd == A_CNXN) {
            s_io_timeout_ms = USB_IO_TIMEOUT_MS;
            ESP_LOGI(TAG, "CNXN OK, 设备标识: %.*s", (int)len, (char *)s_payload);
            return 0;
        }
        if (cmd == A_AUTH) {
            if (a0 == AUTH_TOKEN) {
                if (len != 20) {
                    ESP_LOGE(TAG, "AUTH token 长度异常: %u", (unsigned)len);
                    return -4;
                }
                (void)hash;
                (void)sig;
                auth_tries++;
                int64_t now_ms = xTaskGetTickCount() * portTICK_PERIOD_MS;
                /* 一上来就递公钥：钥匙已被记住 -> 手机立刻回 CNXN，不弹窗；
                   没记住 -> 弹一次框，点“允许”后立刻回 CNXN */
                if (s_pubkey_sent_ms == 0 || (now_ms - s_pubkey_sent_ms) >= 45000) {
                    s_pubkey_sent_ms = now_ms;
                    if (adb_send(A_AUTH, 3, 0, ADB_PUBKEY, (uint32_t)sizeof(ADB_PUBKEY)) != ESP_OK) {
                        return -6;
                    }
                    s_io_timeout_ms = 60000;
                    ESP_LOGW(TAG, "第 %d 次 token: 已递公钥，请点亮并解锁手机点“允许”", auth_tries);
                    ESP_LOGW(TAG, "若这把钥匙已被记住，手机会直接回 CNXN，不弹窗");
                } else {
                    ESP_LOGW(TAG, "第 %d 次 token: 刚递过公钥(可能被拒了)，45 秒内不再打扰，静默等", auth_tries);
                }
            } else {
                ESP_LOGW(TAG, "AUTH 未知分支 arg0=%u", (unsigned)a0);
            }
            continue;
        }
        ESP_LOGD(TAG, "忽略消息 cmd=0x%08x", (unsigned)cmd);
    }
    return -7;
}

static int adb_tcpip(uint16_t port)
{
    char svc[32];
    int n = snprintf(svc, sizeof(svc), "tcpip:%u", (unsigned)port);
    const uint32_t local = 1;
    bool opened = false;
    bool svc_error = false;

    if (adb_send(A_OPEN, local, 0, svc, (uint32_t)n + 1) != ESP_OK) return -1;

    for (int i = 0; i < 20; i++) {
        uint32_t cmd = 0, a0 = 0, a1 = 0;
        size_t len = 0;
        esp_err_t err = adb_read_msg(&cmd, &a0, &a1, s_payload, sizeof(s_payload), &len);

        if (err != ESP_OK) {
            /* adbd 重启本身就会踢掉 USB，已 OKAY 则算成功 */
            if (opened) return 0;
            ESP_LOGE(TAG, "tcpip 读取失败: %s", esp_err_to_name(err));
            return -2;
        }

        if (cmd == A_OKAY) {
            opened = true;
            ESP_LOGI(TAG, "OPEN %s 已被受理 (remote-id=%u)", svc, (unsigned)a1);
        } else if (cmd == A_WRTE) {
            if (len) {
                if (len + 1 < sizeof(s_payload)) {
                    s_payload[len] = 0;
                    /* tcpip 失败时 adbd 会先回显错误文本，再 CLSE */
                    if (strstr((const char *)s_payload, "error") ||
                        strstr((const char *)s_payload, "cannot") ||
                        strstr((const char *)s_payload, "failed")) {
                        svc_error = true;
                    }
                }
                ESP_LOGI(TAG, "设备回显: %.*s", (int)len, (char *)s_payload);
            }
            adb_send(A_OKAY, local, a1, NULL, 0);
        } else if (cmd == A_CLSE) {
            /*
             * "tcpip:" 的正常收尾就是 CLSE：adbd 关掉这条流，然后重启自己切到 TCP 模式。
             * 实测 P40 / HarmonyOS 4.2 即如此——收到 CLSE 就代表端口已经开好了，
             * 不能当成失败（否则会把成功的会话误判成 -3）。
             */
            if (svc_error) return -3;
            ESP_LOGI(TAG, "OPEN %s 已生效（adbd 关闭连接并重启，属正常流程）", svc);
            return 0;
        } else if (cmd == A_CNXN) {
            ESP_LOGW(TAG, "设备重新握手（adbd 重启）");
            return svc_error ? -3 : 0;
        }
    }
    return opened ? 0 : -4;
}

/* 跑一条 shell 命令，把 stdout 收到 out（用于读手机 IP） */
static int adb_shell(const char *cmdline, char *out, size_t outsz)
{
    char svc[96];
    int n = snprintf(svc, sizeof(svc), "shell:%s", cmdline);
    const uint32_t local = 1;
    bool opened = false;
    size_t used = 0;

    if (outsz) out[0] = 0;
    if (adb_send(A_OPEN, local, 0, svc, (uint32_t)n + 1) != ESP_OK) return -1;

    for (int i = 0; i < 40; i++) {
        uint32_t cmd = 0, a0 = 0, a1 = 0;
        size_t len = 0;
        esp_err_t err = adb_read_msg(&cmd, &a0, &a1, s_payload, sizeof(s_payload), &len);
        if (err != ESP_OK) return opened ? 0 : -2;

        if (cmd == A_OKAY) {
            opened = true;
        } else if (cmd == A_WRTE) {
            if (len && outsz && used + len < outsz) {
                memcpy(out + used, s_payload, len);
                used += len;
                out[used] = 0;
            }
            adb_send(A_OKAY, local, a1, NULL, 0);
        } else if (cmd == A_CLSE) {
            return 0;
        } else if (cmd == A_CNXN) {
            return opened ? 0 : -3;
        }
    }
    return opened ? 0 : -4;
}

/* ---------------- 描述符解析 ---------------- */

typedef struct {
    uint8_t itf;
    uint8_t ep_in;
    uint8_t ep_out;
} adb_itf_info_t;

static void dump_config(const usb_config_desc_t *cfg)
{
    const uint8_t *p = (const uint8_t *)cfg;
    const uint8_t *end = p + cfg->wTotalLength;
    ESP_LOGI(TAG, "配置描述符: %u 接口, 总长 %u", (unsigned)cfg->bNumInterfaces, (unsigned)cfg->wTotalLength);
    while (p + 2 <= end && p[0] >= 2) {
        if (p[1] == 0x04 && p[0] >= 9) {
            const usb_intf_desc_t *itf = (const usb_intf_desc_t *)p;
            ESP_LOGI(TAG, "  接口 %u alt %u : class 0x%02x sub 0x%02x proto 0x%02x (%u 端点)",
                     (unsigned)itf->bInterfaceNumber, (unsigned)itf->bAlternateSetting,
                     (unsigned)itf->bInterfaceClass, (unsigned)itf->bInterfaceSubClass,
                     (unsigned)itf->bInterfaceProtocol, (unsigned)itf->bNumEndpoints);
        }
        p += p[0];
    }
}

static int parse_adb_interface(const usb_config_desc_t *cfg, adb_itf_info_t *out)
{
    const uint8_t *p = (const uint8_t *)cfg;
    const uint8_t *end = p + cfg->wTotalLength;
    int itf_no = -1;

    while (p + 2 <= end && p[0] >= 2) {
        if (p[1] == 0x04 && p[0] >= 9) {
            const usb_intf_desc_t *itf = (const usb_intf_desc_t *)p;
            if (itf->bInterfaceClass == 0xFF && itf->bInterfaceSubClass == 0x42 &&
                itf->bInterfaceProtocol == 0x01) {
                itf_no = itf->bInterfaceNumber;
                break;
            }
        }
        p += p[0];
    }
    if (itf_no < 0) return -1;

    out->itf = (uint8_t)itf_no;
    out->ep_in = 0;
    out->ep_out = 0;

    p = (const uint8_t *)cfg;
    bool in_this = false;
    while (p + 2 <= end && p[0] >= 2) {
        if (p[1] == 0x04 && p[0] >= 9) {
            const usb_intf_desc_t *itf = (const usb_intf_desc_t *)p;
            in_this = (itf->bInterfaceNumber == itf_no && itf->bAlternateSetting == 0);
        } else if (p[1] == 0x05 && p[0] >= 7 && in_this) {
            const usb_ep_desc_t *ep = (const usb_ep_desc_t *)p;
            if ((ep->bmAttributes & 0x03) == 0x02) {           /* bulk */
                if (ep->bEndpointAddress & EP_DIR_IN) {
                    if (!out->ep_in) out->ep_in = ep->bEndpointAddress;
                } else if (!out->ep_out) {
                    out->ep_out = ep->bEndpointAddress;
                }
            }
        }
        p += p[0];
    }
    return (out->ep_in && out->ep_out) ? 0 : -2;
}

/* ---------------- 一次完整会话 ---------------- */

static void session_cleanup(usb_device_handle_t dev, int itf)
{
    if (dev) {
        if (itf >= 0) usb_host_interface_release(s_client, dev, (uint8_t)itf);
        usb_host_device_close(s_client, dev);
    }
    if (s_xfer_in) { usb_host_transfer_free(s_xfer_in); s_xfer_in = NULL; }
    if (s_xfer_out) { usb_host_transfer_free(s_xfer_out); s_xfer_out = NULL; }
    /* 会话结束（设备已关）时迟到的回调都已回来，待回收槽可以安全释放（R2） */
    if (s_xfer_stale) {
        SET_STALE_DONE(1);
        xfer_reap_stale();
        if (s_xfer_stale) { ESP_LOGW(TAG, "会话结束时仍有传输对象未回收"); s_xfer_stale = NULL; }
    }
    s_rx_len = 0;
}

static void adb_run_once(uint8_t dev_addr)
{
    usb_device_handle_t dev = NULL;
    const usb_config_desc_t *cfg = NULL;
    adb_itf_info_t info = {0};
    TickType_t t0 = xTaskGetTickCount();

    if (usb_host_device_open(s_client, dev_addr, &dev) != ESP_OK) {
        ESP_LOGW(TAG, "打开设备(addr=%u)失败", (unsigned)dev_addr);
        return;
    }
    if (usb_host_get_active_config_descriptor(dev, &cfg) != ESP_OK || cfg == NULL) {
        ESP_LOGE(TAG, "取配置描述符失败");
        session_cleanup(dev, -1);
        return;
    }

    const usb_device_desc_t *dd = NULL;
    if (usb_host_get_device_descriptor(dev, &dd) == ESP_OK && dd) {
        ESP_LOGI(TAG, "设备 VID=0x%04x PID=0x%04x", dd->idVendor, dd->idProduct);
    }

    int rc = parse_adb_interface(cfg, &info);
    if (rc == -1) {
        ESP_LOGE(TAG, "没找到 ADB 接口 (0xFF/0x42/0x01)");
        dump_config(cfg);
        ESP_LOGE(TAG, "检查：开发者选项里的“USB 调试”是否打开、是否选了“传输文件”");
        session_cleanup(dev, -1);
        return;
    }
    if (rc == -2) {
        ESP_LOGE(TAG, "ADB 接口里缺 bulk 端点");
        dump_config(cfg);
        session_cleanup(dev, -1);
        return;
    }

    ESP_LOGI(TAG, "ADB 接口 %u, ep_in=0x%02x, ep_out=0x%02x",
             (unsigned)info.itf, info.ep_in, info.ep_out);

#if DIAG_IDLE_ONLY == 1
    {
        ESP_LOGW(TAG, "[诊断] 不 claim、不发包，静置 4s");
        for (int i = 0; i < 4; i++) {
            vTaskDelay(pdMS_TO_TICKS(1000));
            ESP_LOGI(TAG, "[诊断] 静置 %ds, 设备仍在", i + 1);
        }
    }
#endif

    esp_err_t err = usb_host_interface_claim(s_client, dev, info.itf, 0);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "认领接口失败: %s", esp_err_to_name(err));
        session_cleanup(dev, info.itf);
        return;
    }

    if (usb_host_transfer_alloc(ADB_MAXDATA + 64, 0, &s_xfer_in) != ESP_OK ||
        usb_host_transfer_alloc(ADB_MAXDATA + 64, 0, &s_xfer_out) != ESP_OK) {
        ESP_LOGE(TAG, "分配传输对象失败");
        session_cleanup(dev, info.itf);
        return;
    }
    s_xfer_in->device_handle = dev;
    s_xfer_out->device_handle = dev;
    s_ep_in = info.ep_in;
    s_ep_out = info.ep_out;
    s_dev_handle = dev;
    s_rx_len = 0;

#if DIAG_IDLE_ONLY == 7
    /* 逐个变体扫：每次会话只测一种，掉了就靠重枚举自动进入下一种 */
    {
        static int idx = 0;
        static const char bShort[] = "host::";
        static const char bFull[] = "host::features=cmd,shell_v2";
        const char *name = "?";
        esp_err_t e;
        int v = idx++ % 6;

        SET_DEV_GONE(0);
        switch (v) {
        case 0:
            name = "CNXN v1.0.1 maxdata=4096 无banner";
            e = adb_send(A_CNXN, 0x01000001u, 4096u, NULL, 0);
            break;
        case 1:
            name = "CNXN v1.0.1 maxdata=262144 无banner";
            e = adb_send(A_CNXN, 0x01000001u, 262144u, NULL, 0);
            break;
        case 2:
            name = "CNXN v1.0.1 maxdata=1048576 无banner";
            e = adb_send(A_CNXN, 0x01000001u, 1048576u, NULL, 0);
            break;
        case 3:
            name = "CNXN v1.0.1 maxdata=1048576 banner=host::";
            e = adb_send(A_CNXN, 0x01000001u, 1048576u, bShort, (uint32_t)sizeof(bShort));
            break;
        case 4:
            name = "CNXN v1.0.1 maxdata=1048576 banner=host::features";
            e = adb_send(A_CNXN, 0x01000001u, 1048576u, bFull, (uint32_t)sizeof(bFull));
            break;
        default:
            name = "CNXN v1.0 maxdata=1048576 banner=host::features(带校验)";
            e = adb_send(A_CNXN, 0x01000000u, 1048576u, bFull, (uint32_t)sizeof(bFull));
            break;
        }
        ESP_LOGW(TAG, "[7] 变体%d %s -> %s", v, name, esp_err_to_name(e));
        vTaskDelay(pdMS_TO_TICKS(400));
        ESP_LOGW(TAG, "[7] 变体%d 结果: %s", v,
                 DEV_GONE() ? "掉了 => 这种 CNXN 被拒" : "设备仍在 => 这种 CNXN 被接受");
        if (!DEV_GONE()) {
            uint32_t cmd = 0, a0 = 0, a1 = 0;
            size_t len = 0;
            esp_err_t r = adb_read_msg(&cmd, &a0, &a1, s_payload, sizeof(s_payload), &len);
            ESP_LOGW(TAG, "[7] 变体%d 回包: %s cmd=0x%08x a0=0x%08x len=%u",
                     v, esp_err_to_name(r), (unsigned)cmd, (unsigned)a0, (unsigned)len);
        }
    }
    session_cleanup(dev, info.itf);
    vTaskDelay(pdMS_TO_TICKS(1500));
    return;
#endif

#if DIAG_IDLE_ONLY == 8
    /* 8: 用“存活变体”(v1.0.1 / 262144 / 无 banner) 发 CNXN，把回包原始字节打出来，能通就直接走到 tcpip:5555 */
    {
        bool connected = false;
        esp_err_t e = adb_send(A_CNXN, 0x01000001u, 262144u, NULL, 0);
        ESP_LOGW(TAG, "[8] 发 CNXN v1.0.1/262144/无banner -> %s", esp_err_to_name(e));

        if (e == ESP_OK) {
            for (int k = 0; k < 6 && !DEV_GONE(); k++) {
                int got = 0;
                s_rx_len = 0;
                esp_err_t r = usb_bulk(s_ep_in, s_xfer_in, NULL, 256, &got);
                if (r != ESP_OK) {
                    ESP_LOGW(TAG, "[8] 第%d次读: %s got=%d", k + 1, esp_err_to_name(r), got);
                    vTaskDelay(pdMS_TO_TICKS(200));
                    continue;
                }
                int n = got > 24 ? 24 : got;
                char hex[100];
                hex[0] = 0;
                for (int i = 0; i < n; i++) {
                    snprintf(hex + i * 3, 4, "%02x ", s_xfer_in->data_buffer[i]);
                }
                ESP_LOGW(TAG, "[8] 第%d次读: got=%d hex=%s", k + 1, got, hex);
                if (got < 24) continue;

                s_rx_len = (size_t)got;
                memcpy(s_rx, s_xfer_in->data_buffer, (size_t)got);

                uint32_t cmd = 0, a0 = 0, a1 = 0;
                size_t len = 0;
                esp_err_t rr = adb_read_msg(&cmd, &a0, &a1, s_payload, sizeof(s_payload), &len);
                ESP_LOGW(TAG, "[8] 解析: %s cmd=0x%08x a0=0x%08x a1=0x%08x len=%u",
                         esp_err_to_name(rr), (unsigned)cmd, (unsigned)a0,
                         (unsigned)a1, (unsigned)len);
                if (rr != ESP_OK) continue;

                if (cmd == A_CNXN) {
                    ESP_LOGW(TAG, "[8] 握手完成, 设备标识: %.*s", (int)len, (char *)s_payload);
                    connected = true;
                    break;
                }
                if (cmd == A_AUTH && a0 == AUTH_TOKEN && len == 20) {
                    uint8_t hash[20];
                    uint8_t sig[256];
                    sha1_calc(s_payload, 20, hash);
                    int rc = rsa_sign_sha1(ADB_KEY_PEM, hash, sig, 256);
                    ESP_LOGW(TAG, "[8] AUTH TOKEN 到手, RSA 签名 rc=%d", rc);
                    if (rc == 0) adb_send(A_AUTH, AUTH_SIGNATURE, 0, sig, 256);
                }
            }
        }

        if (connected) {
            ESP_LOGW(TAG, "[8] 开始 OPEN tcpip:5555");
            int rc = adb_tcpip(5555);
            ESP_LOGW(TAG, "[8] tcpip 结果 rc=%d", rc);
        } else {
            ESP_LOGE(TAG, "[8] 没拿到握手回包, 掉线标志=%d", (int)DEV_GONE());
        }
    }
    session_cleanup(dev, info.itf);
    vTaskDelay(pdMS_TO_TICKS(1500));
    return;
#endif

#if DIAG_IDLE_ONLY == 9
    /* 9: 原始收发 + 全量 hex，把 TOKEN/SHA1/SIG/RSP 都打出来，离机用 Python 比对签名 */
    {
        for (int attempt = 0; attempt < 6 && !DEV_GONE(); attempt++) {
            ESP_LOGW(TAG, "[9] ===== 第 %d 次尝试 =====", attempt + 1);
            s_rx_len = 0;

            esp_err_t e = adb_send(A_CNXN, 0x01000001u, 262144u, NULL, 0);
            ESP_LOGW(TAG, "[9] CNXN -> %s", esp_err_to_name(e));
            if (e != ESP_OK) break;

            int got = 0;
            esp_err_t r = usb_bulk(s_ep_in, s_xfer_in, NULL, 256, &got);
            ESP_LOGW(TAG, "[9] 读1 %s got=%d", esp_err_to_name(r), got);
            if (r != ESP_OK || got < 24) {
                vTaskDelay(pdMS_TO_TICKS(300));
                continue;
            }
            hex_dump_log("[9] HDR", s_xfer_in->data_buffer, got > 32 ? 32 : got);

            memcpy(s_rx, s_xfer_in->data_buffer, (size_t)got);
            s_rx_len = (size_t)got;

            uint32_t cmd = le32_get(s_rx + 0);
            uint32_t a0 = le32_get(s_rx + 4);
            uint32_t a1 = le32_get(s_rx + 8);
            uint32_t dlen = le32_get(s_rx + 12);
            uint32_t magic = le32_get(s_rx + 20);
            ESP_LOGW(TAG, "[9] cmd=0x%08x a0=%u a1=%u len=%u magic=0x%08x",
                     (unsigned)cmd, (unsigned)a0, (unsigned)a1,
                     (unsigned)dlen, (unsigned)magic);
            if (cmd != A_AUTH || a0 != AUTH_TOKEN || dlen != 20) break;

            rx_consume(24);
            if (rx_fill(20) != ESP_OK) {
                ESP_LOGE(TAG, "[9] 读 token 失败");
                break;
            }
            hex_dump_log("[9] TOKEN", s_rx, 20);

            uint8_t hash[20];
            uint8_t sig[256];
            sha1_calc(s_rx, 20, hash);
            rx_consume(20);
            hex_dump_log("[9] SHA1", hash, 20);

            int rc = rsa_sign_sha1(ADB_KEY_PEM, hash, sig, 256);
            ESP_LOGW(TAG, "[9] sign rc=%d", rc);
            hex_dump_log("[9] SIG", sig, 256);

            esp_err_t se = adb_send(A_AUTH, AUTH_SIGNATURE, 0, sig, 256);
            ESP_LOGW(TAG, "[9] 回送签名 -> %s", esp_err_to_name(se));

            int got2 = 0;
            esp_err_t r2 = usb_bulk(s_ep_in, s_xfer_in, NULL, 256, &got2);
            ESP_LOGW(TAG, "[9] 读2 %s got=%d", esp_err_to_name(r2), got2);
            if (r2 == ESP_OK && got2 > 0) {
                hex_dump_log("[9] RSP", s_xfer_in->data_buffer, got2 > 32 ? 32 : got2);
            }
            vTaskDelay(pdMS_TO_TICKS(500));
        }
    }
    session_cleanup(dev, info.itf);
    vTaskDelay(pdMS_TO_TICKS(1500));
    return;
#endif

#if DIAG_IDLE_ONLY == 10
    /* 10: 一次会话连发 4 种 AUTH，看哪种会把手机逼退 */
    {
        uint8_t tok[20];
        uint32_t cmd = 0, a0 = 0, a1 = 0;
        size_t len = 0;

        esp_err_t e = adb_send(A_CNXN, 0x01000001u, 262144u, NULL, 0);
        ESP_LOGW(TAG, "[10] CNXN -> %s", esp_err_to_name(e));
        esp_err_t r = adb_read_msg(&cmd, &a0, &a1, s_payload, sizeof(s_payload), &len);
        ESP_LOGW(TAG, "[10] 首个回包 %s cmd=0x%08x a0=%u len=%u",
                 esp_err_to_name(r), (unsigned)cmd, (unsigned)a0, (unsigned)len);
        if (r == ESP_OK && cmd == A_AUTH && len == 20) {
            memcpy(tok, s_payload, 20);

            for (int v = 0; v < 3; v++) {
                uint8_t hash[20];
                uint8_t sig[256];
                uint8_t z[256];
                esp_err_t se;
                const char *nm;

                if (v == 0) {
                    nm = "CNXN带257字节负载";
                    char big[257];
                    memset(big, 'A', sizeof(big));
                    memcpy(big, "host::", 6);
                    big[256] = 0;
                    se = adb_send(A_CNXN, 0x01000001u, 262144u, big, 257);
                } else if (v == 1) {
                    nm = "A_AUTH 64字节负载";
                    memset(z, 0, sizeof(z));
                    se = adb_send(A_AUTH, AUTH_SIGNATURE, 0, z, 64);
                } else {
                    nm = "A_AUTH 256字节负载";
                    memset(z, 0, sizeof(z));
                    se = adb_send(A_AUTH, AUTH_SIGNATURE, 0, z, 256);
                }
                ESP_LOGW(TAG, "[10] 变体%d %s 发送 -> %s", v, nm, esp_err_to_name(se));

                r = adb_read_msg(&cmd, &a0, &a1, s_payload, sizeof(s_payload), &len);
                ESP_LOGW(TAG, "[10] 变体%d 回包 %s cmd=0x%08x a0=%u len=%u 掉线=%d",
                         v, esp_err_to_name(r), (unsigned)cmd, (unsigned)a0,
                         (unsigned)len, (int)DEV_GONE());
                if (r != ESP_OK) break;
                if (cmd == A_CNXN) {
                    ESP_LOGW(TAG, "[10] *** 变体%d 认证通过 ***", v);
                    break;
                }
                if (cmd == A_AUTH && a0 == AUTH_TOKEN && len == 20) {
                    memcpy(tok, s_payload, 20);
                }
            }
        }
    }
    vTaskDelay(pdMS_TO_TICKS(1500));
    session_cleanup(dev, info.itf);
    return;
#endif

#if DIAG_IDLE_ONLY == 12
    /* 12: 分两包发签名后，先读；读不到再补一个零长度包(ZLP)再读 */
    {
        uint8_t hash[20];
        uint8_t sig[256];
        uint32_t cmd = 0, a0 = 0, a1 = 0;
        size_t len = 0;

        adb_send(A_CNXN, 0x01000001u, 262144u, NULL, 0);
        esp_err_t r = adb_read_msg(&cmd, &a0, &a1, s_payload, sizeof(s_payload), &len);
        ESP_LOGW(TAG, "[12] CNXN 回包 %s cmd=0x%08x len=%u",
                 esp_err_to_name(r), (unsigned)cmd, (unsigned)len);
        if (r == ESP_OK && cmd == A_AUTH && len == 20) {
            sha1_calc(s_payload, 20, hash);
            rsa_sign_sha1(ADB_KEY_PEM, hash, sig, 256);
            ESP_LOGW(TAG, "[12] 发签名(头+负载两包)");
            adb_send(A_AUTH, AUTH_SIGNATURE, 0, sig, 256);

            for (int k = 0; k < 3 && !DEV_GONE(); k++) {
                int got = 0;
                s_rx_len = 0;
                esp_err_t rr = usb_bulk(s_ep_in, s_xfer_in, NULL, 256, &got);
                ESP_LOGW(TAG, "[12] 读%d %s got=%d 掉线=%d",
                         k + 1, esp_err_to_name(rr), got, (int)DEV_GONE());
                if (rr == ESP_OK && got > 0) {
                    hex_dump_log("[12] RSP", s_xfer_in->data_buffer, got > 32 ? 32 : got);
                    break;
                }
                if (k == 1) {
                    ESP_LOGW(TAG, "[12] 补发一个零长度包(ZLP)");
                    int z = 0;
                    esp_err_t ze = usb_bulk(s_ep_out, s_xfer_out, NULL, 0, &z);
                    ESP_LOGW(TAG, "[12] ZLP -> %s", esp_err_to_name(ze));
                }
            }
        }
    }
    vTaskDelay(pdMS_TO_TICKS(1500));
    session_cleanup(dev, info.itf);
    return;
#endif

#if DIAG_IDLE_ONLY == 13
    /* 13: 负载拆短包发签名 -> 静默后用第二个 CNXN 探活 */
    {
        s_io_timeout_ms = 800;
        uint8_t hash[20];
        uint8_t sig[256];
        uint32_t cmd = 0, a0 = 0, a1 = 0;
        size_t len = 0;

        adb_send(A_CNXN, 0x01000001u, 262144u, NULL, 0);
        esp_err_t r = adb_read_msg(&cmd, &a0, &a1, s_payload, sizeof(s_payload), &len);
        ESP_LOGW(TAG, "[13] 步骤A 回包 %s cmd=0x%08x len=%u",
                 esp_err_to_name(r), (unsigned)cmd, (unsigned)len);

        if (r == ESP_OK && cmd == A_AUTH && len == 20) {
            sha1_calc(s_payload, 20, hash);
            rsa_sign_sha1(ADB_KEY_PEM, hash, sig, 256);
            adb_send(A_AUTH, AUTH_SIGNATURE, 0, sig, 256);
            ESP_LOGW(TAG, "[13] 步骤B 已发签名(头24 + 216 + 40)");

            r = adb_read_msg(&cmd, &a0, &a1, s_payload, sizeof(s_payload), &len);
            ESP_LOGW(TAG, "[13] 步骤C 回包 %s cmd=0x%08x a0=%u len=%u 掉线=%d",
                     esp_err_to_name(r), (unsigned)cmd, (unsigned)a0,
                     (unsigned)len, (int)DEV_GONE());

            if (r != ESP_OK && !DEV_GONE()) {
                adb_send(A_CNXN, 0x01000001u, 262144u, NULL, 0);
                r = adb_read_msg(&cmd, &a0, &a1, s_payload, sizeof(s_payload), &len);
                ESP_LOGW(TAG, "[13] 步骤D 再发CNXN后回包 %s cmd=0x%08x len=%u",
                         esp_err_to_name(r), (unsigned)cmd, (unsigned)len);
            }
        }
    }
    vTaskDelay(pdMS_TO_TICKS(1500));
    session_cleanup(dev, info.itf);
    return;
#endif

#if DIAG_IDLE_ONLY == 6
    /* 发 CNXN 后立刻读，抢在掉线前把手机的回包抓下来 */
    {
        static const char bA[] = "host::features=cmd,shell_v2";
        SET_DEV_GONE(0);
        esp_err_t e = adb_send(A_CNXN, 0x01000001u, 262144u, bA, (uint32_t)sizeof(bA));
        ESP_LOGW(TAG, "[6] 发 CNXN(v1.0.1, 262144) -> %s", esp_err_to_name(e));
        for (int k = 0; k < 3; k++) {
            uint32_t cmd = 0, a0 = 0, a1 = 0;
            size_t len = 0;
            s_rx_len = 0;
            esp_err_t r = adb_read_msg(&cmd, &a0, &a1, s_payload, sizeof(s_payload), &len);
            ESP_LOGW(TAG, "[6] 第%d次读: %s cmd=0x%08x a0=0x%08x a1=0x%x len=%u gone=%d",
                     k, esp_err_to_name(r), (unsigned)cmd, (unsigned)a0, (unsigned)a1,
                     (unsigned)len, (int)DEV_GONE());
            if (DEV_GONE() || r != ESP_OK) break;
        }
        if (s_rx_len) {
            ESP_LOGW(TAG, "[6] 残留 %u 字节, 首 16: %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x",
                     (unsigned)s_rx_len, s_rx[0], s_rx[1], s_rx[2], s_rx[3], s_rx[4], s_rx[5],
                     s_rx[6], s_rx[7], s_rx[8], s_rx[9], s_rx[10], s_rx[11], s_rx[12],
                     s_rx[13], s_rx[14], s_rx[15]);
        }
    }
    session_cleanup(dev, info.itf);
    vTaskDelay(pdMS_TO_TICKS(2000));
    return;
#endif

#if DIAG_IDLE_ONLY == 5
    /* 同一次会话里连发四种首包，看手机究竟拒哪一种 */
    {
        static const char bA[] = "host::features=cmd,shell_v2";
        static const char bB[] = "host::";
        for (int i = 0; i < 4; i++) {
            const char *name = "?";
            esp_err_t e;
            uint32_t cmd = 0, a0 = 0, a1 = 0;
            size_t len = 0;

            SET_DEV_GONE(0);
            if (i == 0) {
                name = "垃圾命令 0x12345678";
                e = adb_send(0x12345678u, 0x01000000u, 262144u, NULL, 0);
            } else if (i == 1) {
                name = "CNXN v1.0 maxdata=262144";
                e = adb_send(A_CNXN, 0x01000000u, 262144u, bA, (uint32_t)sizeof(bA));
            } else if (i == 2) {
                name = "CNXN v1.0.1 maxdata=4096";
                e = adb_send(A_CNXN, 0x01000001u, 4096u, bA, (uint32_t)sizeof(bA));
            } else {
                name = "CNXN v1.0 maxdata=262144 banner=host::";
                e = adb_send(A_CNXN, 0x01000000u, 262144u, bB, (uint32_t)sizeof(bB));
            }
            ESP_LOGW(TAG, "[5] #%d 发送 %s -> %s", i, name, esp_err_to_name(e));
            vTaskDelay(pdMS_TO_TICKS(700));
            if (DEV_GONE()) { ESP_LOGW(TAG, "[5] #%d 发完立刻掉 => 这个包被手机拒了", i); break; }

            esp_err_t r = adb_read_msg(&cmd, &a0, &a1, s_payload, sizeof(s_payload), &len);
            ESP_LOGW(TAG, "[5] #%d 回包: %s cmd=0x%08x a0=0x%x len=%u, 设备%s",
                     i, esp_err_to_name(r), (unsigned)cmd, (unsigned)a0, (unsigned)len,
                     DEV_GONE() ? "已掉" : "仍在");
            if (DEV_GONE()) { ESP_LOGW(TAG, "[5] #%d 读的时候掉了", i); break; }
        }
        vTaskDelay(pdMS_TO_TICKS(500));
    }
    session_cleanup(dev, info.itf);
    vTaskDelay(pdMS_TO_TICKS(1500));
    return;
#endif

#if DIAG_IDLE_ONLY == 4
    /* 不用万用表：靠"关掉 GPIO4 看手机掉不掉"反推 VBUS 到底走哪条路 */
    {
        static bool done = false;
        if (!done && VBUS_EN_GPIO >= 0) {
            done = true;
            ESP_LOGW(TAG, "[4] 关闭 VBUS(GPIO%d) 1.5s，观察手机是否断开", VBUS_EN_GPIO);
            gpio_set_level(VBUS_EN_GPIO, !VBUS_EN_LEVEL);
            vTaskDelay(pdMS_TO_TICKS(1500));
            bool gone = DEV_GONE();
            ESP_LOGW(TAG, "[4] 关断期间: %s", gone ? "设备掉了 => VBUS 确实由 GPIO4 这路 MOS 供电(上限约 3V)"
                                                  : "设备没掉 => VBUS 不是走 GPIO4，是直接接 5V 的");
            gpio_set_level(VBUS_EN_GPIO, VBUS_EN_LEVEL);
            vTaskDelay(pdMS_TO_TICKS(3000));
            ESP_LOGW(TAG, "[4] VBUS 恢复 3s 后: %s", DEV_GONE() ? "设备仍未回来" : "设备已回来");
            session_cleanup(dev, info.itf);
            vTaskDelay(pdMS_TO_TICKS(2000));
            return;
        }
    }
#endif

#if DIAG_IDLE_ONLY == 3
    /* 3A 发 1 字节 / 3B 发 64 字节垃圾 / 3C 发真 CNXN —— 看是"任何 OUT"还是"我们的包"踢掉手机 */
    SET_DEV_GONE(0);
    {
        int sent = 0;
        uint8_t one = 0xAA;
        esp_err_t e1 = usb_bulk(s_ep_out, s_xfer_out, &one, 1, &sent);
        vTaskDelay(pdMS_TO_TICKS(2000));
        ESP_LOGW(TAG, "[3A] 发 1 字节: %s sent=%d, 之后设备%s",
                 esp_err_to_name(e1), sent, DEV_GONE() ? "已掉" : "仍在");
    }
    if (!DEV_GONE()) {
        int sent = 0;
        uint8_t junk[64];
        memset(junk, 0xFF, sizeof(junk));
        esp_err_t e2 = usb_bulk(s_ep_out, s_xfer_out, junk, 64, &sent);
        vTaskDelay(pdMS_TO_TICKS(2000));
        ESP_LOGW(TAG, "[3B] 发 64 字节垃圾: %s sent=%d, 之后设备%s",
                 esp_err_to_name(e2), sent, DEV_GONE() ? "已掉" : "仍在");
    }
    if (!DEV_GONE()) {
        static const char b3[] = "host::features=cmd,shell_v2";
        esp_err_t e3 = adb_send(A_CNXN, ADB_VERSION, ADB_MAXDATA, b3, (uint32_t)sizeof(b3));
        vTaskDelay(pdMS_TO_TICKS(2000));
        ESP_LOGW(TAG, "[3C] 发 CNXN: %s, 之后设备%s",
                 esp_err_to_name(e3), DEV_GONE() ? "已掉" : "仍在");
    }
    session_cleanup(dev, info.itf);
    vTaskDelay(pdMS_TO_TICKS(2500));
    return;
#endif

#if DIAG_IDLE_ONLY == 2
    /* 只读不写：看手机是不是连"主机读端点"都受不了 */
    {
        uint32_t cmd = 0, a0 = 0, a1 = 0;
        size_t len = 0;
        esp_err_t r = adb_read_msg(&cmd, &a0, &a1, s_payload, sizeof(s_payload), &len);
        ESP_LOGW(TAG, "[诊断2] 只发 IN 不写: %s len=%u, 设备%s",
                 esp_err_to_name(r), (unsigned)len, DEV_GONE() ? "已掉" : "仍在");
    }
    session_cleanup(dev, info.itf);
    vTaskDelay(pdMS_TO_TICKS(2000));
    return;
#endif

#if DIAG_IDLE_ONLY == 1
    /* 分三段定位：claim 后不发包 / 只发 CNXN / 读一包 */
    SET_DEV_GONE(0);
    vTaskDelay(pdMS_TO_TICKS(4000));
    ESP_LOGW(TAG, "[诊断A] claim 后静置 4s: %s", DEV_GONE() ? "设备掉了 -> claim 就是凶手" : "设备仍在");
    if (!DEV_GONE()) {
        static const char banner2[] = "host::features=cmd,shell_v2";
        adb_send(A_CNXN, ADB_VERSION, ADB_MAXDATA, banner2, (uint32_t)sizeof(banner2));
        vTaskDelay(pdMS_TO_TICKS(3000));
        ESP_LOGW(TAG, "[诊断B] 只发 CNXN 不读: %s", DEV_GONE() ? "发了包就掉 -> 手机不接受我们的包" : "设备仍在");
    }
    if (!DEV_GONE()) {
        uint32_t cmd = 0, a0 = 0, a1 = 0;
        size_t len = 0;
        esp_err_t r = adb_read_msg(&cmd, &a0, &a1, s_payload, sizeof(s_payload), &len);
        ESP_LOGW(TAG, "[诊断C] 读一包: %s cmd=0x%08x len=%u", esp_err_to_name(r), (unsigned)cmd, (unsigned)len);
        ESP_LOGW(TAG, "[诊断C] 读完后设备: %s", DEV_GONE() ? "掉了" : "仍在");
    }
    session_cleanup(dev, info.itf);
    vTaskDelay(pdMS_TO_TICKS(2000));
    return;
#endif

    int hs = -9;
    static const int backoff_ms[] = { 1000, 2000, 4000 };      /* R5：退避重试，不再是固定 5s 死循环 */
    const int max_attempts = (int)(sizeof(backoff_ms) / sizeof(backoff_ms[0]));

    for (int attempt = 0; attempt < max_attempts; attempt++) {
        if (DEV_GONE()) { hs = -8; break; }
        hs = adb_handshake();
        if (hs == 0) break;
        if (DEV_GONE()) { hs = -8; break; }   /* 设备掉了，不是握手逻辑的问题，交给下次枚举 */
        if (attempt + 1 < max_attempts) {
            ESP_LOGW(TAG, "握手未成功 (rc=%d)，%d ms 后进行第 %d 次尝试", hs, backoff_ms[attempt], attempt + 2);
            vTaskDelay(pdMS_TO_TICKS(backoff_ms[attempt]));
        }
    }
    if (hs == -8) ESP_LOGW(TAG, "握手中途设备掉线，本次会话放弃（等下次插拔）");
    if (hs == 0) {
        char ipbuf[320];
        if (adb_shell("ip -f inet addr show wlan0", ipbuf, sizeof(ipbuf)) == 0 && ipbuf[0]) {
            char *q = strstr(ipbuf, "inet ");
            if (q) {
                q += 5;
                char ip[64];
                int k = 0;
                while (*q && *q != '/' && k < (int)sizeof(ip) - 1) ip[k++] = *q++;
                ip[k] = 0;
                ESP_LOGI(TAG, "手机 WLAN IP = %s", ip);
                ESP_LOGI(TAG, "电脑上执行: adb connect %s:%u", ip, (unsigned)ADB_TCP_PORT);
            } else {
                ESP_LOGW(TAG, "手机 wlan0 没有 IP（WLAN 没连?），回显: %s", ipbuf);
            }
        } else {
            ESP_LOGW(TAG, "读手机 IP 失败，稍后手动看 设置->WLAN");
        }
        int tp = adb_tcpip(ADB_TCP_PORT);
        if (tp == 0) {
            ESP_LOGI(TAG, "================ 成功 ================");
            ESP_LOGI(TAG, "手机已在 %u 端口开启 adb over TCP", (unsigned)ADB_TCP_PORT);
            ESP_LOGI(TAG, "电脑上执行: adb connect <手机IP>:%u", (unsigned)ADB_TCP_PORT);
            ESP_LOGI(TAG, "手机IP: 设置 -> WLAN -> 当前网络 里查看");
            ESP_LOGI(TAG, "=====================================");
            SET_DONE(1);
            s_done_ms = xTaskGetTickCount() * portTICK_PERIOD_MS;
            ESP_LOGI(TAG, "任务完成，%d 秒内不再碰手机；超过这个时间手机若重启过，会自动重跑",
                     (int)(DONE_REARM_MS / 1000));
        } else {
            ESP_LOGE(TAG, "tcpip 服务失败 (rc=%d)", tp);
        }
    } else {
        ESP_LOGE(TAG, "握手失败 (rc=%d)，本次会话终止，等下次插拔再试", hs);
    }

    ESP_LOGI(TAG, "本次会话从认领接口到结束存活了 %u ms",
             (unsigned)((xTaskGetTickCount() - t0) * portTICK_PERIOD_MS));

    /* adbd 会重启，这里给足时间让设备重新枚举，避免死循环刷屏 */
    vTaskDelay(pdMS_TO_TICKS(hs == 0 ? 8000 : 5000));

    session_cleanup(dev, info.itf);
}

/* ---------------- 任务 ---------------- */

static void usb_lib_task(void *arg)
{
    (void)arg;
    while (1) {
        uint32_t flags = 0;
        usb_host_lib_handle_events(portMAX_DELAY, &flags);
        if (flags & USB_HOST_LIB_EVENT_FLAGS_NO_CLIENTS) {
            usb_host_device_free_all();
        }
    }
}

static void client_event_cb(const usb_host_client_event_msg_t *msg, void *arg)
{
    (void)arg;
    if (msg->event == USB_HOST_CLIENT_EVENT_NEW_DEV) {
        if (DONE()) {
            /* R1：不再是永久闩锁。adbd 重启带来的重连在几秒内发生，继续保持沉默；
               超过 DONE_REARM_MS 才说明手机很可能重启过、tcpip 已经失效，允许重跑。 */
            int64_t now_ms = xTaskGetTickCount() * portTICK_PERIOD_MS;
            int64_t since = now_ms - s_done_ms;
            if (since < DONE_REARM_MS) {
                ESP_LOGI(TAG, "已完成 tcpip（%lld 秒前），忽略手机重连(addr=%u)，不触发授权弹窗",
                         (long long)(since / 1000), (unsigned)msg->new_dev.address);
                return;
            }
            SET_DONE(0);
            s_pubkey_sent_ms = 0;              /* 允许重新递公钥 */
            ESP_LOGW(TAG, "距上次成功已 %lld 秒，手机可能重启过（tcpip 会失效），重新执行一次",
                     (long long)(since / 1000));
        }
        s_new_dev_addr = msg->new_dev.address;
        SET_DEV_GONE(0);
        ESP_LOGI(TAG, "检测到 USB 设备, addr=%u", (unsigned)s_new_dev_addr);
        xSemaphoreGive(s_new_dev_sem);
    } else if (msg->event == USB_HOST_CLIENT_EVENT_DEV_GONE) {
        SET_DEV_GONE(1);
        static int n_gone = 0;
        n_gone++;
        ESP_LOGW(TAG, "设备已拔出（第 %d 次）", n_gone);
        if (n_gone == 3) {
            ESP_LOGW(TAG, "反复掉线提示: 用万用表量手机 Type-C 端 VBUS-GND，插着跑时低于 4.6V 即供电不足");
        }
    }
}

static void client_task(void *arg)
{
    (void)arg;
    while (1) {
        usb_host_client_handle_events(s_client, portMAX_DELAY);
    }
}

static void adb_task(void *arg)
{
    (void)arg;

    bool pending = (xSemaphoreTake(s_new_dev_sem, pdMS_TO_TICKS(1500)) == pdTRUE);

    /* 上电前手机就插着的话，某些情况下收不到枚举事件，这里兜底扫一遍地址 */
    if (!pending) {
        for (uint8_t a = 1; a <= 7; a++) {
            usb_device_handle_t d = NULL;
            if (usb_host_device_open(s_client, a, &d) == ESP_OK) {
                usb_host_device_close(s_client, d);
                s_new_dev_addr = a;
                pending = true;
                ESP_LOGI(TAG, "扫描到设备, addr=%u", (unsigned)a);
                break;
            }
        }
    }

    while (1) {
        if (pending) {
            pending = false;
            adb_run_once(s_new_dev_addr);
            /* 会话期间可能又来了新事件，别漏掉 */
            pending = (xSemaphoreTake(s_new_dev_sem, 0) == pdTRUE);
        } else {
            pending = (xSemaphoreTake(s_new_dev_sem, pdMS_TO_TICKS(3000)) == pdTRUE);
        }
    }
}

void app_main(void)
{
    ESP_LOGI(TAG, "ESP32-S3 ADB Host 启动, 目标: adb tcpip %u", (unsigned)ADB_TCP_PORT);

    s_io_sem = xSemaphoreCreateBinary();
    s_new_dev_sem = xSemaphoreCreateBinary();

#if VBUS_EN_GPIO >= 0
    /* 先把 VBUS 关掉，等 USB Host 装好再给手机上电，避免半初始化状态枚举 */
    gpio_config_t vbus_io = {0};
    vbus_io.pin_bit_mask = 1ULL << VBUS_EN_GPIO;
    vbus_io.mode = GPIO_MODE_OUTPUT;
    vbus_io.pull_up_en = GPIO_PULLUP_DISABLE;
    vbus_io.pull_down_en = GPIO_PULLDOWN_ENABLE;
    vbus_io.intr_type = GPIO_INTR_DISABLE;
    gpio_config(&vbus_io);
    gpio_set_level(VBUS_EN_GPIO, !VBUS_EN_LEVEL);
#endif

    const usb_host_config_t host_cfg = {
        .intr_flags = ESP_INTR_FLAG_LEVEL1,
    };
    ESP_ERROR_CHECK(usb_host_install(&host_cfg));

    xTaskCreatePinnedToCore(usb_lib_task, "usb_lib", 4096, NULL, 2, NULL, 0);

    const usb_host_client_config_t client_cfg = {
        .is_synchronous = false,
        .max_num_event_msg = 8,
        .async = {
            .client_event_callback = client_event_cb,
            .callback_arg = NULL,
        },
    };
    ESP_ERROR_CHECK(usb_host_client_register(&client_cfg, &s_client));

    xTaskCreatePinnedToCore(client_task, "usb_cli", 4096, NULL, 3, NULL, 0);

#if VBUS_EN_GPIO >= 0
    vTaskDelay(pdMS_TO_TICKS(300));
    ESP_LOGI(TAG, "打开 VBUS (GPIO%d) 给手机供电", VBUS_EN_GPIO);
    gpio_set_level(VBUS_EN_GPIO, VBUS_EN_LEVEL);
#endif

    xTaskCreatePinnedToCore(adb_task, "adb", 10240, NULL, 5, NULL, 1);
}