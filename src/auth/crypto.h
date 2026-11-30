#pragma once

#include <stdint.h>

void AuthCrypto_Encrypt(const uint8_t ubKey[32], const uint8_t ubInput[32], uint8_t ubOutput[32]);
void AuthCrypto_Digest(const uint8_t ubInput[32], uint8_t ubOutput[32]);
