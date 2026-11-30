#pragma once

#include "goldsrc/abi.h"

void Ceasefire_OnPostRunCmd(const local_state_t* pTo);
void Ceasefire_CreateMove(float flFrametime, usercmd_t* pCmd, unsigned short usPlayerButtons);
