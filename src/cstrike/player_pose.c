#include <math.h>
#include <string.h>

#include "cstrike/abi.h"
#include "cstrike/player_pose.h"
#include "cstrike/player_state.h"
#include "features/scoreboard.h"
#include "globals.h"
#include "goldsrc/abi.h"

// https://github.com/rehlds/rehlds/blob/8305936010ccd038af7665a17527df5c53965f58/rehlds/engine/r_studio.cpp#L605-L613
static const int SHIELD_HITBOX = 20;

// how far beside the body a line may pass and still count as on the player
static const float BODY_MARGIN = 8.0F;
// hitboxes drawn longer ago belong to a player no longer in view
static const float MAX_POSE_AGE = 0.1F;

static player_pose_t g_rgPoses[MAX_PLAYERS + 1];

static void TransformPoint(const float (*rgflBone)[4], const float* vecPoint, float* vecOut) {
  for (int iAxis = 0; iAxis < 3; iAxis++)
    vecOut[iAxis] = (rgflBone[iAxis][0] * vecPoint[0]) + (rgflBone[iAxis][1] * vecPoint[1]) +
                    (rgflBone[iAxis][2] * vecPoint[2]) + rgflBone[iAxis][3];
}

// index of the bone with the same name in the drawn model, or a negative value
static int FindDrawnBone(const studiohdr_t* pDrawn, const studiohdr_t* pHeader, int iBone) {
  if (pDrawn == pHeader)
    return iBone;

  const mstudiobone_t* pBones = (const mstudiobone_t*)((const byte*)pHeader + pHeader->boneindex);
  const mstudiobone_t* pDrawnBones =
      (const mstudiobone_t*)((const byte*)pDrawn + pDrawn->boneindex);
  for (int i = 0; i < pDrawn->numbones; i++)
    if (strcmp(pDrawnBones[i].name, pBones[iBone].name) == 0)
      return i;

  return -1;
}

// https://github.com/rehlds/rehlds/blob/8305936010ccd038af7665a17527df5c53965f58/rehlds/engine/r_studio.cpp#L659-L681
// a player without a shield is traced through the first `numhitboxes - 1` hitboxes except the
// shield one
static int CountTracedHitboxes(const studiohdr_t* pHeader, bool bShield) {
  return bShield ? pHeader->numhitboxes : pHeader->numhitboxes - 1;
}

static bool HasShield(const entity_state_t* pState) {
  return pState->weaponmodel &&
         strstr(g_engineStudio.GetModelByIndex(pState->weaponmodel)->name, "shield");
}

// widen the body box by the hitbox corners in the world, the bone matrix maps them from bone space
// into the world the frame drew
static void AddToBody(player_pose_t* pose, const mstudiobbox_t* pHitbox,
                      const float (*rgflBone)[4]) {
  for (unsigned int uCorner = 0; uCorner < 8; uCorner++) {
    float vecLocal[3];
    for (unsigned int uAxis = 0; uAxis < 3; uAxis++)
      vecLocal[uAxis] = uCorner & (1U << uAxis) ? pHitbox->bbmax[uAxis] : pHitbox->bbmin[uAxis];

    float vecWorld[3];
    TransformPoint(rgflBone, vecLocal, vecWorld);
    for (int iAxis = 0; iAxis < 3; iAxis++) {
      pose->vecMins[iAxis] = fminf(pose->vecMins[iAxis], vecWorld[iAxis]);
      pose->vecMaxs[iAxis] = fmaxf(pose->vecMaxs[iAxis], vecWorld[iAxis]);
    }
  }
}

void PlayerPose_Capture(const entity_state_t* pState) {
  // the server traces the hitboxes of the `modelindex` model, while the frame may draw another
  // model over the same skeleton
  const studiohdr_t* pHeader =
      g_engineStudio.Mod_Extradata(g_engineStudio.GetModelByIndex(pState->modelindex));
  const studiohdr_t* pDrawn =
      g_engineStudio.Mod_Extradata(g_engineStudio.SetupPlayerModel(pState->number - 1));

  // the `modelindex` model drawn earlier this frame already gave the exact pose
  player_pose_t* pose = &g_rgPoses[pState->number];
  float flTime = g_enginefuncs.GetClientTime();
  if (pDrawn != pHeader && pose->flTime == flTime)
    return;

  const mstudiobbox_t* pHitboxes =
      (const mstudiobbox_t*)((const byte*)pHeader + pHeader->hitboxindex);
  float (*rgflBones)[3][4] = (float (*)[3][4])g_engineStudio.StudioGetBoneTransform();
  bool bShield = HasShield(pState);

  for (int iAxis = 0; iAxis < 3; iAxis++) {
    pose->vecMins[iAxis] = INFINITY;
    pose->vecMaxs[iAxis] = -INFINITY;
  }

  for (int i = 0; i < CountTracedHitboxes(pHeader, bShield); i++) {
    const mstudiobbox_t* pHitbox = &pHitboxes[i];
    int iDrawnBone = FindDrawnBone(pDrawn, pHeader, pHitbox->bone);
    if ((!bShield && i == SHIELD_HITBOX) || iDrawnBone < 0)
      continue;

    AddToBody(pose, pHitbox, (const float (*)[4])rgflBones[iDrawnBone]);
  }

  pose->flTime = flTime;
}

const player_pose_t* PlayerPose_FindEnemy(int iPlayer) {
  cl_entity_t* pLocal = g_enginefuncs.GetLocalPlayer();
  cl_entity_t* pEnt = g_enginefuncs.GetEntityByIndex(iPlayer);
  const player_pose_t* pose = &g_rgPoses[iPlayer];
  if (iPlayer == pLocal->index || pEnt->curstate.messagenum != pLocal->curstate.messagenum ||
      g_enginefuncs.GetClientTime() - pose->flTime > MAX_POSE_AGE ||
      Scoreboard_IsPlayerDead(iPlayer))
    return NULL;

  int iTeam = PlayerState_GetTeam(iPlayer);
  if (iTeam == PlayerState_GetTeam(pLocal->index) || iTeam == TEAM_SPECTATOR ||
      iTeam == TEAM_UNASSIGNED)
    return NULL;

  return pose;
}

float PlayerPose_LineDistance(const player_pose_t* pose, const float* vecEye,
                              const float* vecForward) {
  float flEnter = 0;
  float flLeave = INFINITY;
  for (int iAxis = 0; iAxis < 3; iAxis++) {
    float flLow = (pose->vecMins[iAxis] - BODY_MARGIN - vecEye[iAxis]) / vecForward[iAxis];
    float flHigh = (pose->vecMaxs[iAxis] + BODY_MARGIN - vecEye[iAxis]) / vecForward[iAxis];
    flEnter = fmaxf(flEnter, fminf(flLow, flHigh));
    flLeave = fminf(flLeave, fmaxf(flLow, flHigh));
  }

  return flEnter <= flLeave ? flEnter : -1;
}

// `PM_TraceLine` takes no `PM_WORLD_ONLY` and returns the previous trace for it
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
bool PlayerPose_IsInSight(const float* vecEye, const float* vecPoint) {
  float vecStart[3] = {vecEye[0], vecEye[1], vecEye[2]};
  float vecEnd[3] = {vecPoint[0], vecPoint[1], vecPoint[2]};
  g_enginefuncs.pEventAPI->EV_SetTraceHull(PM_HULL_POINT);
  pmtrace_t trace;
  g_enginefuncs.pEventAPI->EV_PlayerTrace(vecStart, vecEnd, PM_WORLD_ONLY, -1, &trace);

  return trace.fraction >= 1.0F;
}
