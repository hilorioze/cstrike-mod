#include <string.h>

#include "features/bot.h"
#include "globals.h"
#include "goldsrc/abi.h"
#include "steam/abi.h"

int Bot_IsPlayer(int iEntindex, const hud_player_info_t* pinfo) {
  const char* pszBot = g_enginefuncs.PlayerInfo_ValueForKey(iEntindex, "*bot");

  if (pszBot && strcmp(pszBot, "1") == 0)
    return 1;

  if (!pinfo->name)
    return 0;

  CSteamID steamId = {.m_steamid.m_unAll64Bits = pinfo->m_nSteamID};

  // fake clients may lack the `*bot` marker: catch them by a zero steam id or an anonymous game
  // server account
  return pinfo->m_nSteamID == 0 ||
         steamId.m_steamid.m_comp.m_EAccountType == k_EAccountTypeAnonGameServer;
}

void Bot_ApplyPlayerInfo(int iEntNum, hud_player_info_t* pinfo) {
  if (Bot_IsPlayer(iEntNum, pinfo))
    pinfo->ping = 0;
}

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
const char* Bot_OverridePlayerInfoValue(int iPlayerNum, const char* pszKey, const char* pszValue) {
  if (strcmp(pszKey, "*bot") == 0) {
    hud_player_info_t info = {0};
    g_enginefuncs.pfnGetPlayerInfo(iPlayerNum, &info);

    if (Bot_IsPlayer(iPlayerNum, &info))
      return "1";
  }

  return pszValue;
}
