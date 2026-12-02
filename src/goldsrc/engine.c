#define _GNU_SOURCE  // NOLINT(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)

#include <dlfcn.h>

#include "globals.h"
#include "goldsrc/engine.h"
#include "loader.h"

void* Engine_FindSymbol(const char* pszName) {
  Dl_info engineInfo;
  if (!dladdr((void*)g_enginefuncs.pfnGetCvarFloat, &engineInfo))
    __builtin_trap();

  void* pEngineModule = dlopen(engineInfo.dli_fname, RTLD_LAZY | RTLD_NOLOAD);
  if (!pEngineModule)
    __builtin_trap();

  void* pSymbol = RealDlsym(pEngineModule, pszName);
  if (!pSymbol)
    __builtin_trap();

  dlclose(pEngineModule);

  return pSymbol;
}
