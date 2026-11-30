#pragma once

#include "goldsrc/abi.h"

void AutoFlashlight_Initialize(void);
void AutoFlashlight_HandleKeyEvent(int iDown, int iKeynum, const char* pszCurrentBinding);
void AutoFlashlight_OnPostRunCmd(const local_state_t* pTo);
void AutoFlashlight_CreateMove(usercmd_t* pCmd);
