#pragma once

#include "goldsrc/abi.h"

int Bot_IsPlayer(int iEntindex, const hud_player_info_t* pinfo);
void Bot_ApplyPlayerInfo(int iEntNum, hud_player_info_t* pinfo);
const char* Bot_OverridePlayerInfoValue(int iPlayerNum, const char* pszKey, const char* pszValue);
