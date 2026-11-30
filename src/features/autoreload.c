#include <stdbool.h>

#include "cstrike/abi.h"
#include "cstrike/player_state.h"
#include "features/autoreload.h"
#include "goldsrc/abi.h"
#include "server.h"

static bool g_bEmptyMagazine;
static bool g_bLoadingShells;
static bool g_bAttackHeld;
static bool g_bSecondaryAttackHeld;
static bool g_bReloadInterrupted;

void AutoReload_OnPostRunCmd(const local_state_t* pTo) {
  g_bEmptyMagazine = false;
  g_bLoadingShells = false;

  if (!PlayerState_IsWeaponPredicted(pTo))
    return;

  int iWeaponId = pTo->client.m_iId;

  switch (iWeaponId) {
    // these have no magazine, but custom server weapons based on them may report a clip of 0
    case WEAPON_NONE:
    case WEAPON_KNIFE:
    case WEAPON_HEGRENADE:
    case WEAPON_FLASHBANG:
    case WEAPON_SMOKEGRENADE:
    case WEAPON_C4:
      return;
    case WEAPON_M3:
    case WEAPON_XM1014:
      g_bLoadingShells = pTo->weapondata[iWeaponId].m_fInSpecialReload != 0;
      break;
    default:
      break;
  }

  g_bEmptyMagazine = pTo->weapondata[iWeaponId].m_iClip == 0;
}

void AutoReload_CreateMove(usercmd_t* pCmd) {
  bool bAttackHeld = pCmd->buttons & IN_ATTACK;  // NOLINT(hicpp-signed-bitwise)
  bool bAttackPressed = bAttackHeld && !g_bAttackHeld;
  g_bAttackHeld = bAttackHeld;

  bool bSecondaryAttackHeld = pCmd->buttons & IN_ATTACK2;  // NOLINT(hicpp-signed-bitwise)
  bool bSecondaryAttackPressed = bSecondaryAttackHeld && !g_bSecondaryAttackHeld;
  g_bSecondaryAttackHeld = bSecondaryAttackHeld;

  // a shotgun loads one shell at a time and a held attack fires every shell as soon as it's loaded:
  // keep attack released until the magazine is full, unless it's pressed again to interrupt
  if (!g_bLoadingShells)
    g_bReloadInterrupted = false;
  else if (bAttackPressed || bSecondaryAttackPressed)
    g_bReloadInterrupted = true;

  if (!(g_bEmptyMagazine || (g_bLoadingShells && !g_bReloadInterrupted)) ||
      !Server_IsFeatureEnabled(FEATURE_AUTO_RELOAD))
    return;

  // release attack until the magazine is loaded so the weapon can auto-reload
  pCmd->buttons &= ~IN_ATTACK;  // NOLINT(hicpp-signed-bitwise)

  // weapons reload only with both attacks released, and custom server weapons may fire with the
  // secondary one; a fresh press still passes to zoom or toggle a silencer on an empty magazine
  if (!bSecondaryAttackPressed)
    pCmd->buttons &= ~IN_ATTACK2;  // NOLINT(hicpp-signed-bitwise)
}
