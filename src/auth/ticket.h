#pragma once

#include <stddef.h>
#include <stdint.h>

typedef enum {
  AUTH_INVALID = -1,
  AUTH_STEAM,
  AUTH_NO_STEAM,
  AUTH_OLD_REV_EMU,
  AUTH_STEAM_EMU,
  AUTH_REV_EMU,
  AUTH_SC2009,
  AUTH_REV_EMU_2013,
  AUTH_AVSMP,
  AUTH_SETTI,
  AUTH_KIND_COUNT,
} auth_kind_t;

typedef struct {
  auth_kind_t kind;
  const char* pszKey;
  uint32_t unVolumeId;
  uint32_t unAccountId;
} auth_ticket_config_t;

auth_kind_t AuthTicket_FindKind(const char* pszName);
const char* AuthTicket_GetName(auth_kind_t kind);
size_t AuthTicket_GetSize(auth_kind_t kind);
size_t AuthTicket_GetKeyLimit(auth_kind_t kind);
void AuthTicket_Generate(uint8_t* pubTicket, const auth_ticket_config_t* pConfig);
