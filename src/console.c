#include <stdint.h>
#include <string.h>

#include "console.h"
#include "globals.h"
#include "goldsrc/abi.h"

// the engine refuses a command it already has with a console error, so a rebuilt copy of the
// library points the commands the running game has at its own functions and adds the others
void Console_AddCommand(const char* pszName, void (*pfnFunction)(void)) {
  for (unsigned int unHandle = g_enginefuncs.GetFirstCmdFunctionHandle(); unHandle;
       unHandle = g_enginefuncs.GetNextCmdFunctionHandle(unHandle)) {
    // the handle is the engine's own entry
    cmd_function_t* pCommand =
        (cmd_function_t*)(uintptr_t)unHandle;  // NOLINT(performance-no-int-to-ptr)
    if (strcmp(pCommand->name, pszName) == 0) {
      pCommand->function = pfnFunction;

      return;
    }
  }

  g_enginefuncs.pfnAddCommand((char*)pszName, pfnFunction);
}

// the engine hands back a detached copy for a variable it already has, so a rebuilt copy of the
// library takes the registered one
cvar_t* Console_RegisterVariable(const char* pszName, const char* pszValue, int iFlags) {
  cvar_t* pCvar = g_enginefuncs.pfnGetCvarPointer(pszName);
  if (pCvar)
    return pCvar;

  return g_enginefuncs.pfnRegisterVariable((char*)pszName, (char*)pszValue, iFlags);
}
