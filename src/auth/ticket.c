#include <stdint.h>
#include <string.h>
#include <time.h>

#include "auth/crypto.h"
#include "auth/ticket.h"
#include "steam/abi.h"

enum {
  REV_SIGNATURE = 0x00726576,  // `'rev'` as an msvc multichar constant
  STEAM_EMU_VOLUME_XOR = 0xc9710266U,
};

// wire lengths include the legacy formats' unused tails
static const struct {
  const char* pszName;
  size_t nSize;
  size_t nKeyLimit;
} TICKET_FORMATS[AUTH_KIND_COUNT] = {
    [AUTH_STEAM] = {"steam", 0, 0},
    [AUTH_NO_STEAM] = {"nosteam", 0, 0},
    [AUTH_OLD_REV_EMU] = {"oldrevemu", 10, 0},
    [AUTH_STEAM_EMU] = {"steamemu", 768, 0},
    [AUTH_REV_EMU] = {"revemu", 152, 127},
    [AUTH_SC2009] = {"sc2009", 178, 32},
    [AUTH_REV_EMU_2013] = {"revemu2013", 194, 32},
    [AUTH_AVSMP] = {"avsmp", 28, 0},
    [AUTH_SETTI] = {"setti", 768, 0},
};

auth_kind_t AuthTicket_FindKind(const char* pszName) {
  for (int i = 0; i < AUTH_KIND_COUNT; i++) {
    if (strcmp(pszName, TICKET_FORMATS[i].pszName) == 0)
      return (auth_kind_t)i;
  }

  return AUTH_INVALID;
}

const char* AuthTicket_GetName(auth_kind_t kind) {
  return TICKET_FORMATS[kind].pszName;
}

size_t AuthTicket_GetSize(auth_kind_t kind) {
  return TICKET_FORMATS[kind].nSize;
}

size_t AuthTicket_GetKeyLimit(auth_kind_t kind) {
  return TICKET_FORMATS[kind].nKeyLimit;
}

static void Write32(uint8_t* pubTicket, size_t nOffset, uint32_t unValue) {
  for (size_t i = 0; i < 4; i++)
    pubTicket[nOffset + i] = (uint8_t)(unValue >> (8U * i));
}

// the upper half of the steam id the tickets claim: an individual desktop account in the public
// universe
static uint32_t GetSteamIdHigh(void) {
  CSteamID steamId = {.m_steamid.m_comp = {.m_unAccountInstance = k_unSteamUserDesktopInstance,
                                           .m_EAccountType = k_EAccountTypeIndividual,
                                           .m_EUniverse = k_EUniversePublic}};

  return (uint32_t)(steamId.m_steamid.m_unAll64Bits >> 32U);
}

static uint32_t RevHash(const char* pszKey) {
  uint32_t unHash = 0x4e67c6a7;
  // the emulators hash the key as signed chars
  for (; *pszKey; pszKey++)
    unHash ^= (unHash >> 2U) + (uint32_t)(int32_t)(int8_t)*pszKey + (32U * unHash);

  return unHash;
}

static void GenerateRevTicket(uint8_t* pubTicket, const auth_ticket_config_t* pConfig) {
  uint32_t unHash = RevHash(pConfig->pszKey);
  Write32(pubTicket, 0, pConfig->kind == AUTH_REV_EMU ? 0x4a : 0x53);
  Write32(pubTicket, 4, unHash);
  Write32(pubTicket, 8, REV_SIGNATURE);
  Write32(pubTicket, 16, unHash << 1U);
  Write32(pubTicket, 20, GetSteamIdHigh());

  size_t nKeyLength = strlen(pConfig->pszKey);
  if (pConfig->kind == AUTH_REV_EMU) {
    memcpy(pubTicket + 24, pConfig->pszKey, nKeyLength);

    return;
  }

  size_t nDataOffset = 24;
  if (pConfig->kind == AUTH_REV_EMU_2013) {
    // copied from the original revemu2013 generator; reunion doesn't read these fields
    uint32_t unNow = (uint32_t)time(NULL);
    Write32(pubTicket, 24, unNow + 90123U);
    pubTicket[27] = (uint8_t)~(pubTicket[27] + pubTicket[24]);
    Write32(pubTicket, 28, ~unNow);
    Write32(pubTicket, 32, (unHash << 1U) >> 3U);
    nDataOffset = 40;
  }

  uint8_t rgubAuthData[32] = {0};
  memcpy(rgubAuthData, pConfig->pszKey, nKeyLength);
  static const uint8_t rgubEncryptionKey[] = "0123456789ABCDEFGHIJKLMNOPQRSTUV";
  static const uint8_t rgubWrappingKey[] = "_YOU_SERIOUSLY_NEED_TO_GET_LAID_";
  AuthCrypto_Encrypt(rgubEncryptionKey, rgubAuthData, pubTicket + nDataOffset);
  AuthCrypto_Encrypt(rgubWrappingKey, rgubEncryptionKey, pubTicket + nDataOffset + 32);
  AuthCrypto_Digest(rgubAuthData, pubTicket + nDataOffset + 64);
}

void AuthTicket_Generate(uint8_t* pubTicket, const auth_ticket_config_t* pConfig) {
  memset(pubTicket, 0, AuthTicket_GetSize(pConfig->kind));

  switch (pConfig->kind) {
    case AUTH_OLD_REV_EMU:
      Write32(pubTicket, 0, 0xffff);
      Write32(pubTicket, 4, pConfig->unVolumeId);
      break;
    case AUTH_STEAM_EMU:
      Write32(pubTicket, 80, UINT32_MAX);
      // steamemu sends the volume serial xored
      Write32(pubTicket, 84, (pConfig->unVolumeId ^ STEAM_EMU_VOLUME_XOR) & 0x7fffffffU);
      break;
    case AUTH_REV_EMU:
    case AUTH_SC2009:
    case AUTH_REV_EMU_2013:
      GenerateRevTicket(pubTicket, pConfig);
      break;
    case AUTH_AVSMP:
      Write32(pubTicket, 0, 0x14);
      Write32(pubTicket, 12, pConfig->unAccountId);
      Write32(pubTicket, 16, GetSteamIdHigh());
      break;
    case AUTH_SETTI:
      Write32(pubTicket, 0, 0xd4ca7f7b);
      Write32(pubTicket, 4, 0xc7db6023);
      Write32(pubTicket, 8, 0x6d6a2e1f);
      Write32(pubTicket, 20, 0xb4c43105);
      break;
    default:
      break;
  }
}
