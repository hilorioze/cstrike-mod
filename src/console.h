#pragma once

#include "goldsrc/abi.h"

void Console_AddCommand(const char* pszName, void (*pfnFunction)(void));
cvar_t* Console_RegisterVariable(const char* pszName, const char* pszValue, int iFlags);
