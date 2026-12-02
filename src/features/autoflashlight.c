#include <stdbool.h>
#include <string.h>

#include "cstrike/player_state.h"
#include "features/autoflashlight.h"
#include "goldsrc/abi.h"
#include "goldsrc/engine.h"
#include "server.h"

enum {
  IMPULSE_FLASHLIGHT = 100,
  NO_KEY = -1,
};

static bool g_bAlive;
static const qboolean* g_pKeyDown;
static int g_iFlashlightKey = NO_KEY;

void AutoFlashlight_Initialize(void) {
  g_pKeyDown = Engine_FindSymbol("keydown");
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
