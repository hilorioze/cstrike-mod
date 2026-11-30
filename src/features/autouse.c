#include <stdbool.h>

#include "cstrike/player_state.h"
#include "features/autouse.h"
#include "goldsrc/abi.h"
#include "server.h"

static bool g_bAlive;
static bool g_bUsePassed;

void AutoUse_OnPostRunCmd(const local_state_t* pTo) {
  g_bAlive = PlayerState_IsAlive(pTo);
}

void AutoUse_CreateMove(usercmd_t* pCmd) {
  // NOLINTNEXTLINE(hicpp-signed-bitwise)
  if (!g_bAlive || !(pCmd->buttons & IN_USE) || !Server_IsFeatureEnabled(FEATURE_AUTO_USE)) {
    g_bUsePassed = false;

    return;
  }

  // the server uses most entities only on a fresh press: release use in every other command so a
  // held use presses again
  if (g_bUsePassed)
    pCmd->buttons &= ~IN_USE;  // NOLINT(hicpp-signed-bitwise)

  g_bUsePassed = !g_bUsePassed;
}
