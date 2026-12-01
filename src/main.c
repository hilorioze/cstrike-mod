#define _GNU_SOURCE  // NOLINT(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)

#include <dlfcn.h>
#include <stddef.h>
#include <string.h>

#include "globals.h"
#include "hooks/client.h"
#include "hooks/clipboard.h"
#include "hooks/studio.h"
#include "loader.h"

static void* (*g_pfnDlsymOriginal)(void*, const char*);

void* RealDlsym(void* pHandle, const char* pszSymbol) {
  // take the next preloaded `dlsym`, not libc's: the steam overlay's `close` doesn't close anything
  // until the overlay's own `dlsym` has run
  if (!g_pfnDlsymOriginal) {
    void* (*pfnLibcDlsym)(void*, const char*) = dlvsym(RTLD_NEXT, "dlsym", "GLIBC_2.0");
    g_pfnDlsymOriginal = pfnLibcDlsym(RTLD_NEXT, "dlsym");
  }

  // glibc looks up `RTLD_NEXT` after the library `dlsym` returns to: jump instead of calling so it
  // returns straight to our caller
  __attribute__((musttail)) return g_pfnDlsymOriginal(pHandle, pszSymbol);
}

static struct {
  const char* pszName;
  const char* pszLib;
  void* pOriginal;
  void* pHook;
} g_rgDlsymHooks[] = {
    {"dlsym", NULL, NULL, dlsym},
    // no library filter: sdl gets the steam overlay's `XNextEvent`, which has to stay in the chain
    {"XNextEvent", NULL, &g_clipboardOrigFuncs.pfnXNextEvent, Clipboard_NextEvent},
    {"XSendEvent", NULL, &g_clipboardOrigFuncs.pfnXSendEvent, Clipboard_SendEvent},
    {"Initialize", "cstrike/cl_dlls/client.so", &g_clientOrigFuncs.pfnInitialize, Initialize},
    {"HUD_VidInit", "cstrike/cl_dlls/client.so", &g_clientOrigFuncs.pfnHUD_VidInit, HUD_VidInit},
    {"HUD_Frame", "cstrike/cl_dlls/client.so", &g_clientOrigFuncs.pfnHUD_Frame, HUD_Frame},
    {"CL_CreateMove", "cstrike/cl_dlls/client.so", &g_clientOrigFuncs.pfnCL_CreateMove,
     CL_CreateMove},
    {"CL_IsThirdPerson", "cstrike/cl_dlls/client.so", &g_clientOrigFuncs.pfnCL_IsThirdPerson,
     CL_IsThirdPerson},
    {"V_CalcRefdef", "cstrike/cl_dlls/client.so", &g_clientOrigFuncs.pfnV_CalcRefdef, V_CalcRefdef},
    {"HUD_PostRunCmd", "cstrike/cl_dlls/client.so", &g_clientOrigFuncs.pfnHUD_PostRunCmd,
     HUD_PostRunCmd},
    {"HUD_AddEntity", "cstrike/cl_dlls/client.so", &g_clientOrigFuncs.pfnHUD_AddEntity,
     HUD_AddEntity},
    {"HUD_AddEntity", "cstrike/cl_dlls/client_orig.so", &g_clientOrigFuncs.pfnHUD_AddEntityNative,
     HUD_AddEntityNative},
    {"HUD_DrawNormalTriangles", "cstrike/cl_dlls/client.so",
     &g_clientOrigFuncs.pfnHUD_DrawNormalTriangles, HUD_DrawNormalTriangles},
    {"HUD_Key_Event", "cstrike/cl_dlls/client.so", &g_clientOrigFuncs.pfnHUD_Key_Event,
     HUD_Key_Event},
    {"HUD_GetStudioModelInterface", "cstrike/cl_dlls/client.so",
     &g_clientOrigFuncs.pfnHUD_GetStudioModelInterface, HUD_GetStudioModelInterface},
    {NULL}};

// NOLINTNEXTLINE(readability-identifier-naming)
__attribute__((visibility("default"))) void* dlsym(void* handle, const char* symbol) {
  // `RTLD_NEXT` lookups have to reach glibc through jumps only, see `RealDlsym`
  if (handle == RTLD_NEXT) {
    __attribute__((musttail)) return RealDlsym(handle, symbol);
  }

  void* ptr = RealDlsym(handle, symbol);
  Dl_info info;

  for (int i = 0; g_rgDlsymHooks[i].pszName; i++) {
    if (strcmp(symbol, g_rgDlsymHooks[i].pszName) != 0)
      continue;

    if (g_rgDlsymHooks[i].pszLib &&
        (!dladdr(ptr, &info) || !strstr(info.dli_fname, g_rgDlsymHooks[i].pszLib)))
      continue;

    if (g_rgDlsymHooks[i].pOriginal)
      *(void**)g_rgDlsymHooks[i].pOriginal = ptr;

    return g_rgDlsymHooks[i].pHook;
  }

  return ptr;
}
