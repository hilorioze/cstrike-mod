#define _GNU_SOURCE  // NOLINT(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)

#include <dlfcn.h>
#include <stdbool.h>
#include <string.h>

#include "cstrike/player_state.h"
#include "features/autoflashlight.h"
#include "globals.h"
#include "goldsrc/abi.h"
#include "loader.h"
#include "server.h"

enum {
  IMPULSE_FLASHLIGHT = 100,
  NO_KEY = -1,
};

static bool g_bAlive;
static const qboolean* g_pKeyDown;
static int g_iFlashlightKey = NO_KEY;

void AutoFlashlight_Initialize(void) {
  Dl_info engineInfo;
  if (!dladdr((void*)g_enginefuncs.pfnGetCvarFloat, &engineInfo))
    __builtin_trap();

  void* pEngineModule = dlopen(engineInfo.dli_fname, RTLD_LAZY | RTLD_NOLOAD);
  if (!pEngineModule)
    __builtin_trap();

  g_pKeyDown = RealDlsym(pEngineModule, "keydown");
  if (!g_pKeyDown)
    __builtin_trap();

  dlclose(pEngineModule);
}

// the engine reports a release to the client only for presses the client swallowed, and not at all
// once the console took the keys, so remember the pressed key and follow the engine's own key state
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
void AutoFlashlight_HandleKeyEvent(int iDown, int iKeynum, const char* pszCurrentBinding) {
  if (iDown && pszCurrentBinding && strcmp(pszCurrentBinding, "impulse 100") == 0)
    g_iFlashlightKey = iKeynum;
}

void AutoFlashlight_OnPostRunCmd(const local_state_t* pTo) {
  g_bAlive = PlayerState_IsAlive(pTo);
}

void AutoFlashlight_CreateMove(usercmd_t* pCmd) {
  if (g_iFlashlightKey == NO_KEY)
    return;

  if (!g_pKeyDown[g_iFlashlightKey]) {
    g_iFlashlightKey = NO_KEY;

    return;
  }

  // every impulse toggles the flashlight; leave impulses of other binds pressed meanwhile
  if (g_bAlive && pCmd->impulse == 0 && Server_IsFeatureEnabled(FEATURE_AUTO_FLASHLIGHT))
    pCmd->impulse = IMPULSE_FLASHLIGHT;
}
