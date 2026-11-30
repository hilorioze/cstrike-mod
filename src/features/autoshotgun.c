#include <stdbool.h>

#include "cstrike/abi.h"
#include "cstrike/player_state.h"
#include "features/autoshotgun.h"
#include "goldsrc/abi.h"
#include "server.h"

static bool g_bShotgun;
static bool g_bAttackPassed;

void AutoShotgun_OnPostRunCmd(const local_state_t* pTo) {
  g_bShotgun = false;

  if (!PlayerState_IsWeaponPredicted(pTo))
    return;

  int iWeaponId = pTo->client.m_iId;

  g_bShotgun = iWeaponId == WEAPON_M3 || iWeaponId == WEAPON_XM1014;
}

void AutoShotgun_CreateMove(usercmd_t* pCmd) {
  // NOLINTNEXTLINE(hicpp-signed-bitwise)
  if (!g_bShotgun || !(pCmd->buttons & IN_ATTACK) ||
      !Server_IsFeatureEnabled(FEATURE_AUTO_SHOTGUN)) {
    g_bAttackPassed = false;

    return;
  }

  // keep a shotgun firing even when it fires once per press: release attack in every other command,
  // a shot is at most one command late
  if (g_bAttackPassed)
    pCmd->buttons &= ~IN_ATTACK;  // NOLINT(hicpp-signed-bitwise)

  g_bAttackPassed = !g_bAttackPassed;
}
