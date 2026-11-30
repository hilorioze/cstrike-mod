#define _GNU_SOURCE  // NOLINT(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)

#include <dlfcn.h>

#include "goldsrc/abi.h"
#include "loader.h"
#include "vgui2/abi.h"

enum {
  KEY_COUNT = 256,
};

// NOLINTNEXTLINE(readability-identifier-naming)
static void (*g_pfnKey_EventOriginal)(int key, qboolean down);
static void (*g_pfnKey_ClearStatesOriginal)(void);
static void (*g_pfnClientDLL_ClearStatesOriginal)(void);

static void* g_pVGuiPaint;
static qboolean* g_pKeyDown;
static IInputInternal** g_ppInputInternal;

static void ResolveEngine(void* pCaller) {
  Dl_info info;
  dladdr(pCaller, &info);
  void* pEngine = dlopen(info.dli_fname, RTLD_NOW | RTLD_NOLOAD);

  g_pfnKey_EventOriginal = RealDlsym(pEngine, "Key_Event");
  g_pfnKey_ClearStatesOriginal = RealDlsym(pEngine, "Key_ClearStates");
  g_pfnClientDLL_ClearStatesOriginal = RealDlsym(pEngine, "ClientDLL_ClearStates");
  g_pVGuiPaint = RealDlsym(pEngine, "VGuiWrap2_Paint");
  g_pKeyDown = RealDlsym(pEngine, "keydown");
  g_ppInputInternal = RealDlsym(pEngine, "g_InputInternal");
}

// the original releases all 256 keys, and a release runs the `-` command of a `+` bind even for a
// key that isn't held, printing `Unknown command` for every script bind
static void ReleaseEngineKeys(void) {
  for (int iKey = 0; iKey < KEY_COUNT; iKey++) {
    if (g_pKeyDown[iKey])
      g_pfnKey_EventOriginal(iKey, false);
  }

  g_pfnKey_ClearStatesOriginal();
  g_pfnClientDLL_ClearStatesOriginal();
}

// vgui misses the releases sent while the window is out of focus, and a shift or ctrl it still
// holds turns a click in the server browser into a range or toggle selection
static void ReleaseVguiKeys(void) {
  IInputInternal* pInput = *g_ppInputInternal;

  for (KeyCode code = 0; code < KEY_LAST; code++) {
    if (pInput->vtable->IsKeyDown(pInput, code))
      pInput->vtable->InternalKeyCodeReleased(pInput, code);
  }
}

// the engine clears the keys when the game ui closes and when the window gets focus back: keep the
// game's keys held across focus changes, e.g. attack, until the key is pressed and released again
__attribute__((visibility("default"))) void ClearIOStates(void) __asm__("_Z13ClearIOStatesv");

void ClearIOStates(void) {
  void* pCaller = __builtin_return_address(0);
  if (!g_pfnKey_EventOriginal)
    ResolveEngine(pCaller);

  Dl_info info;
  dladdr(pCaller, &info);
  // focus changes come through `CGame::AppActivate` and its unexported copy, which `dladdr` can't
  // name, so tell them apart from `VGuiWrap2_Paint` instead
  if (info.dli_saddr == g_pVGuiPaint)
    ReleaseEngineKeys();
  else
    ReleaseVguiKeys();
}
