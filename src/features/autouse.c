#include <stdbool.h>

#include "cstrike/player_state.h"
#include "cstrike/use_target.h"
#include "features/autouse.h"
#include "goldsrc/abi.h"
#include "server.h"

static bool g_bAlive;

static clientdata_t g_client;

static bool g_bUsePassed;

void AutoUse_OnPostRunCmd(const local_state_t* pTo) {
  g_bAlive = PlayerState_IsAlive(pTo);
  g_client = pTo->client;
}

void AutoUse_CreateMove(float flFrametime, usercmd_t* pCmd) {
  // NOLINTNEXTLINE(hicpp-signed-bitwise)
  bool bUse = g_bAlive && (pCmd->buttons & IN_USE) && Server_IsFeatureEnabled(FEATURE_AUTO_USE);

  // the server picks the entity from where the command ends
  clientdata_t end;
  PlayerState_PredictCommandEnd(&g_client, flFrametime, &end);

  // parachutes and continuous entities need use held, so repeat it only at an entity acting on
  // every press
  if (!bUse || UseTarget_Find(&end, pCmd->viewangles) != USE_TARGET_REPRESS) {
    g_bUsePassed = false;

    return;
  }

  // the server uses most entities only on a fresh press: release use in every other command so a
  // held use presses again
  if (g_bUsePassed)
    pCmd->buttons &= ~IN_USE;  // NOLINT(hicpp-signed-bitwise)

  g_bUsePassed = !g_bUsePassed;
}
