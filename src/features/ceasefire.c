#include <stdbool.h>

#include "cstrike/abi.h"
#include "cstrike/player_pose.h"
#include "cstrike/player_state.h"
#include "features/ceasefire.h"
#include "goldsrc/abi.h"
#include "server.h"

static bool g_bGun;

static clientdata_t g_client;

// the enemy the held attack last had under the crosshair, 0 before one
static int g_iTarget;

void Ceasefire_OnPostRunCmd(const local_state_t* pTo) {
  int iWeaponId = pTo->client.m_iId;

  g_bGun = PlayerState_IsAlive(pTo) && iWeaponId != WEAPON_NONE && iWeaponId != WEAPON_KNIFE &&
           iWeaponId != WEAPON_HEGRENADE && iWeaponId != WEAPON_SMOKEGRENADE &&
           iWeaponId != WEAPON_FLASHBANG && iWeaponId != WEAPON_C4;

  g_client = pTo->client;
}

// an enemy under the crosshair the world doesn't hide, or 0
static int FindEnemyOnLine(const float* vecEye, const float* vecForward) {
  for (int iPlayer = 1; iPlayer <= MAX_PLAYERS; iPlayer++) {
    const player_pose_t* pose = PlayerPose_FindEnemy(iPlayer);
    if (!pose)
      continue;

    float flDistance = PlayerPose_LineDistance(pose, vecEye, vecForward);
    if (flDistance < 0)
      continue;

    float vecEnter[3];
    for (int iAxis = 0; iAxis < 3; iAxis++)
      vecEnter[iAxis] = vecEye[iAxis] + (vecForward[iAxis] * flDistance);
    if (PlayerPose_IsInSight(vecEye, vecEnter))
      return iPlayer;
  }

  return 0;
}

// the enemy is alive, drawn and its body middle open to the eye
static bool IsEnemyInSight(int iPlayer, const float* vecEye) {
  const player_pose_t* pose = PlayerPose_FindEnemy(iPlayer);
  if (!pose)
    return false;

  float vecMiddle[3];
  for (int iAxis = 0; iAxis < 3; iAxis++)
    vecMiddle[iAxis] = (pose->vecMins[iAxis] + pose->vecMaxs[iAxis]) * 0.5F;

  return PlayerPose_IsInSight(vecEye, vecMiddle);
}

void Ceasefire_CreateMove(float flFrametime, usercmd_t* pCmd, unsigned short usPlayerButtons) {
  // other features release attack in some commands of a held one, so the hold is the player's own
  // NOLINTNEXTLINE(hicpp-signed-bitwise)
  if (!g_bGun || !(usPlayerButtons & IN_ATTACK) || !Server_IsFeatureEnabled(FEATURE_CEASEFIRE)) {
    g_iTarget = 0;

    return;
  }

  float vecEye[3];
  float vecForward[3];
  PlayerState_GetAttackLine(&g_client, flFrametime, pCmd, vecEye, vecForward);

  int iOnLine = FindEnemyOnLine(vecEye, vecForward);
  if (iOnLine != 0)
    g_iTarget = iOnLine;

  // a fresh hold fires anywhere, and recoil lifting the crosshair off a live target keeps firing;
  // once the target dies or hides, hold fire until another enemy is under the crosshair, so the
  // magazine isn't spent on nothing
  if (g_iTarget == 0 || iOnLine != 0 || IsEnemyInSight(g_iTarget, vecEye))
    return;

  pCmd->buttons &= ~IN_ATTACK;  // NOLINT(hicpp-signed-bitwise)
}
