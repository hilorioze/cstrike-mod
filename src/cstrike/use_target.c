#include <math.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#include "cstrike/abi.h"
#include "cstrike/use_target.h"
#include "globals.h"
#include "goldsrc/abi.h"

typedef struct {
  const char* pszStart;
  size_t nLength;
} token_t;

typedef struct {
  token_t classname;
  int iSubmodel;
  unsigned int uSpawnflags;
  float flHealth;
} map_entity_t;

typedef struct {
  float vecMins[3];
  float vecMaxs[3];
} box_t;

static char g_szWorldName[sizeof(((model_t*)NULL)->name)];
static use_target_t* g_pSubmodelTargets;

// compilers quote every key and value, braces stand alone
static token_t NextToken(const char** ppszData) {
  const char* pszStart = *ppszData + strspn(*ppszData, " \t\r\n");
  if (*pszStart != '"') {
    size_t nLength = *pszStart != '\0';  // stay on the terminator so every later token ends there
    *ppszData = pszStart + nLength;

    return (token_t){.pszStart = pszStart, .nLength = nLength};
  }

  // some maps cut the lump off inside a value, so it ends at the terminator
  const char* pszValue = pszStart + 1;
  size_t nLength = strcspn(pszValue, "\"");
  *ppszData = pszValue + nLength + (pszValue[nLength] == '"');

  return (token_t){.pszStart = pszValue, .nLength = nLength};
}

static bool TokenIs(token_t token, const char* pszText) {
  return token.nLength == strlen(pszText) && strncmp(token.pszStart, pszText, token.nLength) == 0;
}

// mirror the server's `ObjectCaps` of the brush entities the map spawns
static use_target_t ClassifyEntity(const map_entity_t* pEntity) {
  token_t classname = pEntity->classname;
  unsigned int uSpawnflags = pEntity->uSpawnflags;

  // https://github.com/rehlds/ReGameDLL_CS/blob/1f16a7f25c14225931f8df1abc51f68d18ded839/regamedll/dlls/cbase.h#L518-L526
  if (TokenIs(classname, "func_button") || TokenIs(classname, "func_rot_button")) {
    // a positive health makes the button shootable and drops its use
    if (pEntity->flHealth > 0)
      return USE_TARGET_NONE;

    // a touch-only button still takes the pick but has no use action
    return uSpawnflags & SF_BUTTON_TOUCH_ONLY ? USE_TARGET_HOLD : USE_TARGET_REPRESS;
  }

  // https://github.com/rehlds/ReGameDLL_CS/blob/1f16a7f25c14225931f8df1abc51f68d18ded839/regamedll/dlls/doors.h#L51-L57
  if (TokenIs(classname, "func_door") || TokenIs(classname, "func_door_rotating") ||
      TokenIs(classname, "func_water"))
    return uSpawnflags & SF_DOOR_USE_ONLY ? USE_TARGET_REPRESS : USE_TARGET_NONE;

  // https://github.com/rehlds/ReGameDLL_CS/blob/1f16a7f25c14225931f8df1abc51f68d18ded839/regamedll/dlls/buttons.cpp#L1312-L1321
  if (TokenIs(classname, "button_target"))
    return uSpawnflags & SF_BTARGET_USE ? USE_TARGET_REPRESS : USE_TARGET_NONE;

  // https://github.com/rehlds/ReGameDLL_CS/blob/1f16a7f25c14225931f8df1abc51f68d18ded839/regamedll/dlls/buttons.h#L83-L93
  if (TokenIs(classname, "momentary_rot_button"))
    return uSpawnflags & SF_MOMENTARY_DOOR ? USE_TARGET_NONE : USE_TARGET_HOLD;

  if (TokenIs(classname, "func_healthcharger") || TokenIs(classname, "func_recharge") ||
      TokenIs(classname, "func_pushable"))
    return USE_TARGET_HOLD;

  // a second press releases the tank
  if (TokenIs(classname, "func_tankcontrols"))
    return USE_TARGET_HOLD;

  return USE_TARGET_NONE;
}

static void LoadWorld(const model_t* pWorld) {
  strcpy(g_szWorldName, pWorld->name);  // NOLINT(clang-analyzer-security.insecureAPI.strcpy)

  free(g_pSubmodelTargets);
  g_pSubmodelTargets = calloc(pWorld->numsubmodels, sizeof(*g_pSubmodelTargets));

  map_entity_t entity = {.iSubmodel = -1};
  const char* pszData = pWorld->entities;
  for (token_t key = NextToken(&pszData); *key.pszStart != '\0'; key = NextToken(&pszData)) {
    if (TokenIs(key, "{"))
      continue;

    if (TokenIs(key, "}")) {
      if (entity.iSubmodel != -1)
        g_pSubmodelTargets[entity.iSubmodel] = ClassifyEntity(&entity);

      entity = (map_entity_t){.iSubmodel = -1};

      continue;
    }

    // every value ends at its closing quote, which stops the number parsers
    token_t value = NextToken(&pszData);
    if (TokenIs(key, "classname"))
      entity.classname = value;
    else if (TokenIs(key, "model") && value.pszStart[0] == '*')
      entity.iSubmodel = (int)strtol(value.pszStart + 1, NULL, 10);
    else if (TokenIs(key, "spawnflags"))
      entity.uSpawnflags = strtoul(value.pszStart, NULL, 10);
    else if (TokenIs(key, "health"))
      entity.flHealth = strtof(value.pszStart, NULL);
  }
}

// https://github.com/rehlds/ReGameDLL_CS/blob/1f16a7f25c14225931f8df1abc51f68d18ded839/regamedll/dlls/cbase.cpp#L783-L825
static box_t GetCollisionBox(const cl_entity_t* pEnt) {
  const entity_state_t* pState = &pEnt->curstate;
  const model_t* pModel = pEnt->model;

  box_t box;

  bool bRotated = pState->angles[0] != 0 || pState->angles[1] != 0 || pState->angles[2] != 0;
  if (pState->solid == SOLID_BSP && bRotated) {
    float flRadius = 0;
    for (int i = 0; i < 3; i++)
      flRadius = fmaxf(flRadius, fmaxf(fabsf(pModel->mins[i]), fabsf(pModel->maxs[i])));

    for (int i = 0; i < 3; i++) {
      box.vecMins[i] = pState->origin[i] - flRadius - 1;
      box.vecMaxs[i] = pState->origin[i] + flRadius + 1;
    }

    return box;
  }

  for (int i = 0; i < 3; i++) {
    box.vecMins[i] = pState->origin[i] + pModel->mins[i] - 1;
    box.vecMaxs[i] = pState->origin[i] + pModel->maxs[i] + 1;
  }

  return box;
}

// https://github.com/rehlds/rehlds/blob/8305936010ccd038af7665a17527df5c53965f58/rehlds/engine/pr_cmds.cpp#L873-L884
static float BoxDistanceSquared(const box_t* pBox, const float* vecPoint) {
  float flDistanceSquared = 0;
  for (int i = 0; i < 3; i++) {
    float flDelta = fmaxf(pBox->vecMins[i] - vecPoint[i], fmaxf(vecPoint[i] - pBox->vecMaxs[i], 0));
    flDistanceSquared += flDelta * flDelta;
  }

  return flDistanceSquared;
}

static float DotProduct(const float* a, const float* b) {
  return (a[0] * b[0]) + (a[1] * b[1]) + (a[2] * b[2]);
}

// entities the last update left out are gone or out of view
static bool IsFresh(const cl_entity_t* pEnt) {
  return pEnt->curstate.messagenum == g_enginefuncs.GetLocalPlayer()->curstate.messagenum;
}

// the use target of a brush entity within reach of the player, with its collision box
static use_target_t GetBrushTarget(const cl_entity_t* pEnt, const clientdata_t* pClient,
                                   box_t* pBox) {
  if (!IsFresh(pEnt) || pEnt->model->name[0] != '*')
    return USE_TARGET_NONE;

  use_target_t target = g_pSubmodelTargets[strtol(pEnt->model->name + 1, NULL, 10)];
  if (target == USE_TARGET_NONE)
    return USE_TARGET_NONE;

  *pBox = GetCollisionBox(pEnt);
  if (BoxDistanceSquared(pBox, pClient->origin) > MAX_PLAYER_USE_RADIUS * MAX_PLAYER_USE_RADIUS)
    return USE_TARGET_NONE;

  return target;
}

static void LoadCurrentWorld(void) {
  const model_t* pWorld = g_enginefuncs.GetEntityByIndex(0)->model;
  if (strcmp(pWorld->name, g_szWorldName) != 0)
    LoadWorld(pWorld);
}

// https://github.com/rehlds/ReGameDLL_CS/blob/1f16a7f25c14225931f8df1abc51f68d18ded839/regamedll/dlls/player.cpp#L4394-L4417
use_target_t UseTarget_Find(const clientdata_t* pClient, const float* vecViewAngles) {
  LoadCurrentWorld();

  float vecForward[3];
  g_enginefuncs.pfnAngleVectors(vecViewAngles, vecForward, NULL, NULL);

  use_target_t target = USE_TARGET_NONE;
  float flMaxDot = VIEW_FIELD_NARROW;
  // not `ent->index + 1`: slots the engine never filled hold index 0
  for (int iEntity = 1;; iEntity++) {
    cl_entity_t* pEnt = g_enginefuncs.GetEntityByIndex(iEntity);
    if (!pEnt)
      break;

    box_t box;
    use_target_t entTarget = GetBrushTarget(pEnt, pClient, &box);
    if (entTarget == USE_TARGET_NONE)
      continue;

    float vecLineOfSight[3];
    for (int i = 0; i < 3; i++)
      vecLineOfSight[i] =
          ((box.vecMins[i] + box.vecMaxs[i]) * 0.5F) - pClient->origin[i] - pClient->view_ofs[i];

    float flDot =
        DotProduct(vecLineOfSight, vecForward) / sqrtf(DotProduct(vecLineOfSight, vecLineOfSight));
    if (flDot > flMaxDot) {
      flMaxDot = flDot;
      target = entTarget;
    }
  }

  return target;
}

int UseTarget_FindAssistPoint(const clientdata_t* pClient, const float* vecViewAngles,
                              float flMaxAngle, float* vecPoint) {
  LoadCurrentWorld();

  float vecForward[3];
  g_enginefuncs.pfnAngleVectors(vecViewAngles, vecForward, NULL, NULL);

  float vecEye[3];
  for (int i = 0; i < 3; i++)
    vecEye[i] = pClient->origin[i] + pClient->view_ofs[i];

  int iFound = 0;
  float flMaxDot = cosf(flMaxAngle * (float)M_PI / 180.0F);
  for (int iEntity = 1;; iEntity++) {
    cl_entity_t* pEnt = g_enginefuncs.GetEntityByIndex(iEntity);
    if (!pEnt)
      break;

    box_t box;
    if (GetBrushTarget(pEnt, pClient, &box) == USE_TARGET_NONE)
      continue;

    // the server picks the entity whose center is closest to the view, so aim at the center
    float vecCenter[3];
    float vecDirection[3];
    for (int i = 0; i < 3; i++) {
      vecCenter[i] = (box.vecMins[i] + box.vecMaxs[i]) * 0.5F;
      vecDirection[i] = vecCenter[i] - vecEye[i];
    }

    float flDot =
        DotProduct(vecDirection, vecForward) / sqrtf(DotProduct(vecDirection, vecDirection));
    if (flDot <= flMaxDot)
      continue;

    flMaxDot = flDot;
    iFound = iEntity;
    for (int i = 0; i < 3; i++)
      vecPoint[i] = vecCenter[i];
  }

  return iFound;
}
