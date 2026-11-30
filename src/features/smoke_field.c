#include "features/smoke_field.h"
#include "goldsrc/abi.h"
#include "server.h"

void SmokeField_ApplyEntity(int iType, cl_entity_t* pEnt) {
  if (!Server_IsFeatureEnabled(FEATURE_SMOKE_FIELD_TRANSPARENCY))
    return;

  if (iType != ET_TEMPENTITY || pEnt->model->type != mod_sprite)
    return;

  // the engine spawns every puff of an alpha `TE_FIREFIELD` with this exact look
  if (pEnt->curstate.rendermode != kRenderTransAlpha || pEnt->curstate.renderamt != 128 ||
      pEnt->curstate.renderfx != kRenderFxNoDissipation)
    return;

  // a sight line through the field crosses a couple dozen puffs, so each one has to be faint
  pEnt->curstate.renderamt = 32;
}
