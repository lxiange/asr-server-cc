#ifndef VK_MBEDTLS_USER_CONFIG_H
#define VK_MBEDTLS_USER_CONFIG_H

/* Disable inline assembly for portable FTLC compilation across macOS arm64 & Linux */
#undef MBEDTLS_HAVE_ASM
#undef MBEDTLS_AESNI_C
#undef MBEDTLS_AESCE_C
#undef MBEDTLS_PADLOCK_C
#undef MBEDTLS_SHA256_USE_ARMV8_A_CRYPTO_IF_PRESENT
#undef MBEDTLS_SHA256_USE_ARMV8_A_CRYPTO_ONLY

/* Enable pthread locking for multi-threaded HTTPS/WSS clients */
#define MBEDTLS_THREADING_C
#define MBEDTLS_THREADING_PTHREAD

#endif
