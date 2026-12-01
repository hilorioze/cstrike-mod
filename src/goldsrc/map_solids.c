#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#include "globals.h"
#include "goldsrc/abi.h"
#include "goldsrc/engine.h"
#include "goldsrc/map_solids.h"

// the world first, as the engine's `CL_SetSolidEntities` sets it
static void AddWorld(playermove_t* pPlayerMove, model_t* pWorldModel) {
  pPlayerMove->physents[0] = (physent_t){.model = pWorldModel, .solid = SOLID_BSP};
  pPlayerMove->numphysent = 1;
}

// every brush entity as the server spawned it: the baselines it sends on connecting hold them all,
// where it left them and whether they're solid, doors closed and breakables whole
static void AddSpawnedBrushes(playermove_t* pPlayerMove) {
  // the engine's `CL_SetSolidEntities` stops at a full list too
  for (int iEntity = 1; pPlayerMove->numphysent < MAX_PHYSENTS; iEntity++) {
    const cl_entity_t* pEnt = g_enginefuncs.GetEntityByIndex(iEntity);
    // past the last entity the map can have
    if (!pEnt)
      return;

    const entity_state_t* pState = &pEnt->baseline;
    if (pState->modelindex == 0 || pState->solid == SOLID_NOT || pState->solid == SOLID_TRIGGER)
      continue;

    // none past the models the client keeps, as in the baselines of the players' slots
    model_t* pModel = g_engineStudio.GetModelByIndex(pState->modelindex);
    if (!pModel || pModel->type != mod_brush)
      continue;

    physent_t* pPhysent = &pPlayerMove->physents[pPlayerMove->numphysent++];
    *pPhysent = (physent_t){.model = pModel,
                            .info = iEntity,
                            .solid = pState->solid,
                            .skin = pState->skin,
                            .rendermode = pState->rendermode,
                            .movetype = pState->movetype};
    // NOLINTBEGIN(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
    memcpy(pPhysent->origin, pState->origin, sizeof(vec3_t));
    memcpy(pPhysent->angles, pState->angles, sizeof(vec3_t));
    memcpy(pPhysent->mins, pState->mins, sizeof(vec3_t));
    memcpy(pPhysent->maxs, pState->maxs, sizeof(vec3_t));
    // NOLINTEND(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
  }
}

bool MapSolids_Run(void (*pfnTraces)(void)) {
  // the client has no entities outside a game, and while connecting it has the world's model only
  // once the map's resources are loaded
  const cl_entity_t* pWorld = g_enginefuncs.GetEntityByIndex(0);
  if (!pWorld || !pWorld->model)
    return false;

  // the movement state the engine's traces read their entities from
  playermove_t* pPlayerMove = *(playermove_t**)Engine_FindSymbol("pmove");

  // the player's movement prediction sets the list again before it next reads it, but the engine
  // may trace against it before then
  int iSaved = pPlayerMove->numphysent;
  size_t nSavedSize = sizeof(physent_t) * (size_t)iSaved;
  physent_t* pSaved = malloc(nSavedSize);
  // NOLINTNEXTLINE(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
  memcpy(pSaved, pPlayerMove->physents, nSavedSize);

  AddWorld(pPlayerMove, pWorld->model);
  AddSpawnedBrushes(pPlayerMove);
  pfnTraces();

  // NOLINTNEXTLINE(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
  memcpy(pPlayerMove->physents, pSaved, nSavedSize);
  pPlayerMove->numphysent = iSaved;
  free(pSaved);

  return true;
}
