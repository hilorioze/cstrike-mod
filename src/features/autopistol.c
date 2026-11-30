#include "cstrike/abi.h"
#include "cstrike/player_state.h"
#include "features/autopistol.h"
#include "goldsrc/abi.h"
#include "server.h"

static bool g_bReleaseAttack;

void AutoPistol_OnPostRunCmd(const local_state_t* pTo) {
  g_bReleaseAttack = false;

  if (!PlayerState_IsWeaponPredicted(pTo))
    return;

  int iWeaponId = pTo->client.m_iId;

  switch (iWeaponId) {
    case WEAPON_GLOCK18:
      // NOLINTNEXTLINE(hicpp-signed-bitwise)
      if (pTo->weapondata[iWeaponId].m_iWeaponState & WPNSTATE_GLOCK18_BURST_MODE)
        return;

      break;
    case WEAPON_P228:
    case WEAPON_ELITE:
    case WEAPON_FIVESEVEN:
    case WEAPON_USP:
    case WEAPON_DEAGLE:
      break;
    default:
      return;
  }

  // cs stores `m_iShotsFired` in the prediction field named `m_fInZoom` for some reason
  g_bReleaseAttack = pTo->weapondata[iWeaponId].m_fInZoom > 0;
}

void AutoPistol_CreateMove(usercmd_t* pCmd) {
  if (!g_bReleaseAttack || !Server_IsFeatureEnabled(FEATURE_AUTO_PISTOL))
    return;

  // release attack until the weapon simulation resets its semi-auto shot counter
  pCmd->buttons &= ~IN_ATTACK;  // NOLINT(hicpp-signed-bitwise)
}
